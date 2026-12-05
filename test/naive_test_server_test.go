package test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

// testCertificate is a self-signed certificate as a relay entry has one (relay-entry-v1 section 4.2): ECDSA P-256,
// the server's public IPv4 address in the SAN.
type testCertificate struct {
	der      []byte
	tls      tls.Certificate
	certPath string
	keyPath  string
}

// relayEntryAddress is the address in the SAN of the test certificates: not 127.0.0.1, where the servers listen,
// so that a connection that passes shows that the address is not checked.
var relayEntryAddress = net.IPv4(192, 0, 2, 1)

func generateSelfSignedCertificate(t *testing.T, commonName string, notBefore, notAfter time.Time) testCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          randomSerialNumber(t),
		Subject:               pkix.Name{CommonName: commonName},
		IPAddresses:           []net.IP{relayEntryAddress},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	directory := t.TempDir()
	certificate := testCertificate{
		der:      der,
		tls:      tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		certPath: filepath.Join(directory, "cert.pem"),
		keyPath:  filepath.Join(directory, "key.pem"),
	}
	require.NoError(t, os.WriteFile(certificate.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	require.NoError(t, os.WriteFile(certificate.keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certificate
}

// loadTestCertificate reads the first certificate of the PEM file certPath and, if keyPath is not empty, its key.
func loadTestCertificate(certPath, keyPath string) (testCertificate, error) {
	certificate := testCertificate{certPath: certPath, keyPath: keyPath}
	content, err := os.ReadFile(certPath)
	if err != nil {
		return certificate, err
	}
	block, _ := pem.Decode(content)
	if block == nil {
		return certificate, os.ErrInvalid
	}
	certificate.der = block.Bytes
	if keyPath != "" {
		certificate.tls, err = tls.LoadX509KeyPair(certPath, keyPath)
	}
	return certificate, err
}

func validSelfSignedCertificate(t *testing.T, commonName string) testCertificate {
	return generateSelfSignedCertificate(t, commonName, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0))
}

// naiveTestServer is a minimal naive server, over HTTP/2 or HTTP/3 (quic-go), with the certificate it is given:
//   - GET answers 200 with the protocol of the request in Test-Proto;
//   - CONNECT records the request header and answers by the host of the destination: "refuse-<status>.test" with
//     that status and the fields of refusalHeader, and anything else with 200, Niko-Attest-Nonce and Padding, then
//     echoes the tunnel with naive's padding of the first frames;
//   - to "padding-reply-<type>.test", with a padding-type-request that offers type, it answers padding-type-reply:
//     type, and for type 0 echoes the tunnel unpadded and records what it read;
//   - to "unsolicited-padding-reply.test" it answers padding-type-reply: 0 whatever the request offered, and echoes
//     the tunnel padded, as a server that has not seen the client ask;
//   - it records the supported groups of every ClientHello;
//   - it records how the request of each padded tunnel ended, and ends its answer there;
//   - to "linger-silent.test", and any other "linger-silent<...>.test", it does not end its answer where the request
//     ended: it sends nothing more and waits for the client to give the stream up, which it records;
//   - to "linger-trickle.test" it sends lingerTrickles more bytes after the request's end, one every trickleEvery, and
//     then ends its answer;
//   - to "linger-answer-<n>.test" it waits n microseconds after the request's end, then sends lingerTrickles more
//     bytes, a frame each and back to back, and ends its answer.
type naiveTestServer struct {
	t    *testing.T
	quic bool
	port uint16

	access   sync.Mutex
	requests map[string]http.Header   // by the destination of the CONNECT
	unpadded map[string][]byte        // what an unpadded tunnel read, by the destination of the CONNECT
	ends     map[string]error         // how the request of a tunnel ended, by the destination: io.EOF for its end
	curves   [][]tls.CurveID          // the supported groups of each ClientHello
	gone     map[string]chan struct{} // closed when the client gave up the stream of a tunnel left open, by the destination

	// how often "linger-trickle.test" sends a byte after the request's end; set before the client dials
	trickleEvery time.Duration
}

// lingerTrickles is how many bytes "linger-trickle.test" and "linger-answer-<n>.test" send after the request's end:
// with the echo's frame, within naive's padded frames.
const lingerTrickles = 6

const naiveTestNonce = "bm9uY2Ugb2YgdGhlIHRlc3Qgc2VydmVyLCAzMiBieXRlcw"

// refusalHeader holds the fields of a refusal, by status: one field repeated, to see that every value comes back.
func refusalHeader(status int) http.Header {
	header := http.Header{"Padding": {strings.Repeat("~", 30)}}
	switch status {
	case http.StatusForbidden:
		header.Set("Niko-Refused", "attest-required")
		header.Set("Niko-Lists-Version", "1042")
	case http.StatusTooManyRequests:
		header.Set("Retry-After", "30")
		header.Add("Niko-Note", "first")
		header.Add("Niko-Note", "second")
	case http.StatusServiceUnavailable:
		header.Set("Niko-Refused", "unavailable")
	}
	return header
}

func startNaiveTestServer(t *testing.T, quicServer bool, certificate testCertificate) *naiveTestServer {
	t.Helper()
	s := &naiveTestServer{t: t, quic: quicServer, requests: make(map[string]http.Header), unpadded: make(map[string][]byte), ends: make(map[string]error), gone: make(map[string]chan struct{})}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate.tls},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			s.access.Lock()
			s.curves = append(s.curves, slices.Clone(hello.SupportedCurves))
			s.access.Unlock()
			return nil, nil
		},
	}
	if !quicServer {
		server := httptest.NewUnstartedServer(s)
		server.EnableHTTP2 = true
		server.TLS = tlsConfig
		server.StartTLS()
		t.Cleanup(server.Close)
		s.port = uint16(server.Listener.Addr().(*net.TCPAddr).Port)
		return s
	}
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	s.port = uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
	server := &http3.Server{
		Handler:    s,
		TLSConfig:  http3.ConfigureTLSConfig(tlsConfig),
		QUICConfig: &quic.Config{MaxIdleTimeout: 30 * time.Second},
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(udpConn)
	}()
	t.Cleanup(func() {
		server.Close()
		udpConn.Close()
		<-served
	})
	return s
}

func (s *naiveTestServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		w.Header().Set("Test-Proto", r.Proto)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
		return
	}
	s.access.Lock()
	s.requests[r.Host] = r.Header.Clone()
	s.access.Unlock()

	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if status, found := strings.CutPrefix(strings.TrimSuffix(host, ".test"), "refuse-"); found {
		code, err := strconv.Atoi(status)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for name, values := range refusalHeader(code) {
			w.Header()[name] = values
		}
		w.WriteHeader(code)
		return
	}

	paddingType, negotiating := strings.CutPrefix(strings.TrimSuffix(host, ".test"), "padding-reply-")
	offered := slices.ContainsFunc(strings.Split(r.Header.Get("Padding-Type-Request"), ","), func(offer string) bool {
		return strings.TrimSpace(offer) == paddingType
	})
	if !negotiating || !offered {
		paddingType = ""
	}

	w.Header().Set("Niko-Attest-Nonce", naiveTestNonce)
	w.Header().Set("Padding", strings.Repeat("~", 30))
	if paddingType != "" {
		w.Header().Set("Padding-Type-Reply", paddingType)
	} else if host == "unsolicited-padding-reply.test" {
		w.Header().Set("Padding-Type-Reply", "0")
	}
	w.WriteHeader(http.StatusOK)
	flusher := w.(http.Flusher)
	flusher.Flush()
	if paddingType == "0" {
		_ = s.unpaddedEcho(r.Host, r.Body, w, flusher)
		return
	}
	frames := &naiveFrames{writer: w, flusher: flusher}
	err = naiveEcho(r.Body, frames)
	s.access.Lock()
	s.ends[r.Host] = err
	s.access.Unlock()
	answerAfter, answers := strings.CutPrefix(strings.TrimSuffix(host, ".test"), "linger-answer-")
	switch {
	case strings.HasPrefix(host, "linger-silent"):
		gone := s.streamGone(r.Host)
		<-r.Context().Done()
		close(gone)
	case answers:
		micros, err := strconv.Atoi(answerAfter)
		if err != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Duration(micros) * time.Microsecond):
		}
		for range lingerTrickles {
			if frames.write([]byte{'.'}) != nil {
				return
			}
		}
	case host == "linger-trickle.test":
		for range lingerTrickles {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(s.trickleEvery):
			}
			if frames.write([]byte{'.'}) != nil {
				return
			}
		}
	}
}

// streamGone is closed when the client gives up the stream of the tunnel to destination that the server left open
// ("linger-silent<...>.test").
func (s *naiveTestServer) streamGone(destination string) chan struct{} {
	s.access.Lock()
	defer s.access.Unlock()
	if s.gone[destination] == nil {
		s.gone[destination] = make(chan struct{})
	}
	return s.gone[destination]
}

// requestEnd returns how the request of the tunnel to destination ended: io.EOF where the client ended it, another
// error where the stream broke off, nil while it lasts (or if there was none).
func (s *naiveTestServer) requestEnd(destination string) error {
	s.access.Lock()
	defer s.access.Unlock()
	return s.ends[destination]
}

// unpaddedEcho writes back what it reads as it is, and records it under destination.
func (s *naiveTestServer) unpaddedEcho(destination string, reader io.Reader, writer io.Writer, flusher http.Flusher) error {
	buffer := make([]byte, 65535)
	for {
		n, err := reader.Read(buffer)
		if n > 0 {
			s.access.Lock()
			s.unpadded[destination] = append(s.unpadded[destination], buffer[:n]...)
			s.access.Unlock()
			if _, err := writer.Write(buffer[:n]); err != nil {
				return err
			}
			flusher.Flush()
		}
		if err != nil {
			return err
		}
	}
}

// unpaddedBytes returns what the unpadded tunnel to destination has read so far.
func (s *naiveTestServer) unpaddedBytes(destination string) []byte {
	s.access.Lock()
	defer s.access.Unlock()
	return slices.Clone(s.unpadded[destination])
}

// clientHelloCurves returns the supported groups of each ClientHello so far.
func (s *naiveTestServer) clientHelloCurves() [][]tls.CurveID {
	s.access.Lock()
	defer s.access.Unlock()
	return slices.Clone(s.curves)
}

// requestHeader returns the header of the CONNECT to destination, nil if there was none.
func (s *naiveTestServer) requestHeader(destination string) http.Header {
	s.access.Lock()
	defer s.access.Unlock()
	return s.requests[destination]
}

// naivePaddedFrames is how many frames naive pads in each direction.
const naivePaddedFrames = 8

// naiveFrames writes a tunnel's answer with naive's padding of the first frames: a frame is the length of the payload
// (2 bytes, big endian), the length of the padding (1 byte), the payload and the padding.
type naiveFrames struct {
	writer  io.Writer
	flusher http.Flusher
	written int
}

func (f *naiveFrames) write(payload []byte) error {
	if f.written < naivePaddedFrames {
		const paddingLength = 16
		framed := make([]byte, 3+len(payload)+paddingLength)
		binary.BigEndian.PutUint16(framed, uint16(len(payload)))
		framed[2] = paddingLength
		copy(framed[3:], payload)
		payload = framed
	}
	f.written++
	if _, err := f.writer.Write(payload); err != nil {
		return err
	}
	f.flusher.Flush()
	return nil
}

// naiveEcho writes back what it reads, both with naive's padding of the first frames.
func naiveEcho(reader io.Reader, frames *naiveFrames) error {
	buffer := make([]byte, 65535)
	for frame := 0; ; frame++ {
		var payload []byte
		if frame < naivePaddedFrames {
			var header [3]byte
			if _, err := io.ReadFull(reader, header[:]); err != nil {
				return err
			}
			payload = buffer[:binary.BigEndian.Uint16(header[:2])]
			if _, err := io.ReadFull(reader, payload); err != nil {
				return err
			}
			if _, err := io.CopyN(io.Discard, reader, int64(header[2])); err != nil {
				return err
			}
		} else {
			n, err := reader.Read(buffer)
			if n == 0 && err != nil {
				return err
			}
			payload = buffer[:n]
		}
		if err := frames.write(payload); err != nil {
			return err
		}
	}
}
