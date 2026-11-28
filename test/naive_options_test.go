package test

import (
	"context"
	"crypto/tls"
	"strconv"
	"strings"
	"testing"
	"time"

	cronet "github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// postQuantumGroups are the TLS named groups with a post-quantum part: SecP256r1MLKEM768, X25519MLKEM768,
// SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024 and the draft X25519Kyber768Draft00.
var postQuantumGroups = []tls.CurveID{0x11EB, 0x11EC, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399}

// TestNaiveNoPostQuantum: with NoPostQuantum the ClientHellos of the engine offer no post-quantum group (any of
// postQuantumGroups) among their supported groups; without it they offer X25519MLKEM768 (0x11EC). Over HTTP/2,
// where Go's TLS server sees the ClientHello.
func TestNaiveNoPostQuantum(t *testing.T) {
	require.NoError(t, cronet.CheckExactServerCertificatesSupport())
	certificate := validSelfSignedCertificate(t, "relay entry")

	for _, noPostQuantum := range []bool{false, true} {
		t.Run("NoPostQuantum="+strconv.FormatBool(noPostQuantum), func(t *testing.T) {
			server := startNaiveTestServer(t, false, certificate)
			client := startRelayStyleClientWith(t, server, [][]byte{certificate.der}, func(options *cronet.NaiveClientOptions) {
				options.NoPostQuantum = noPostQuantum
			})
			require.Equal(t, noPostQuantum, strings.Contains(client.ExperimentalOptions(), `"no_post_quantum":true`),
				client.ExperimentalOptions())

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddrHostPort("post-quantum.test", 443))
			require.NoError(t, err)
			defer conn.Close()
			requireEcho(t, conn.(cronet.NaiveConn), "through the tunnel")

			hellos := server.clientHelloCurves()
			require.NotEmpty(t, hellos, "the server saw no ClientHello")
			for _, curves := range hellos {
				if noPostQuantum {
					for _, group := range postQuantumGroups {
						require.NotContains(t, curves, group, "supported groups %v", curves)
					}
				} else {
					require.Contains(t, curves, tls.X25519MLKEM768, "supported groups %v", curves)
				}
			}
		})
	}
}

// TestNaiveNegotiatePaddingType: with NegotiatePaddingType a blocking dial offers "padding-type-request: 1, 0". A
// server that answers padding-type-reply: 0 gets an unpadded tunnel, byte for byte what the client wrote, and its
// unpadded answer reads back as it is; one that answers 1, or nothing, gets naive's padded framing of the first
// frames (naiveEcho reads and writes only that framing). DialEarly offers nothing, so its tunnel stays padded.
func TestNaiveNegotiatePaddingType(t *testing.T) {
	require.NoError(t, cronet.CheckExactServerCertificatesSupport())
	certificate := validSelfSignedCertificate(t, "relay entry")
	// more than naivePaddedFrames writes, so that a padded tunnel would also pass its unpadded frames
	var messages []string
	for i := 0; i < naivePaddedFrames+3; i++ {
		messages = append(messages, "message "+strconv.Itoa(i)+" "+strings.Repeat("x", i*100))
	}

	for _, transport := range naiveTestTransports {
		t.Run(transport.name, func(t *testing.T) {
			server := startNaiveTestServer(t, transport.quic, certificate)
			client := startRelayStyleClientWith(t, server, [][]byte{certificate.der}, func(options *cronet.NaiveClientOptions) {
				options.NegotiatePaddingType = true
			})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			t.Run("reply 0: unpadded", func(t *testing.T) {
				destination := M.ParseSocksaddrHostPort("padding-reply-0.test", 443)
				conn, err := client.DialContext(ctx, "tcp", destination)
				require.NoError(t, err)
				defer conn.Close()
				require.Equal(t, "1, 0", server.requestHeader(destination.String()).Get("Padding-Type-Request"))
				require.Equal(t, "0", conn.(cronet.NaiveConn).ResponseHeader().Get("Padding-Type-Reply"))
				for _, message := range messages {
					requireEcho(t, conn.(cronet.NaiveConn), message)
				}
				require.Equal(t, strings.Join(messages, ""), string(server.unpaddedBytes(destination.String())),
					"the server did not read the bytes the client wrote, unpadded")
			})

			for _, host := range []string{"padding-reply-1.test", "no-padding-reply.test"} {
				t.Run(host+": padded", func(t *testing.T) {
					destination := M.ParseSocksaddrHostPort(host, 443)
					conn, err := client.DialContext(ctx, "tcp", destination)
					require.NoError(t, err)
					defer conn.Close()
					require.Equal(t, "1, 0", server.requestHeader(destination.String()).Get("Padding-Type-Request"))
					for _, message := range messages {
						requireEcho(t, conn.(cronet.NaiveConn), message)
					}
					require.Empty(t, server.unpaddedBytes(destination.String()))
				})
			}

			t.Run("DialEarly offers nothing", func(t *testing.T) {
				destination := M.ParseSocksaddrHostPort("padding-reply-0.test", 8443)
				conn, err := client.DialEarly(ctx, destination)
				require.NoError(t, err)
				defer conn.Close()
				for _, message := range messages {
					requireEcho(t, conn, message)
				}
				require.NoError(t, conn.HandshakeContext(ctx))
				require.Empty(t, server.requestHeader(destination.String()).Values("Padding-Type-Request"))
				require.Empty(t, conn.ResponseHeader().Values("Padding-Type-Reply"))
				require.Empty(t, server.unpaddedBytes(destination.String()))
			})
		})
	}

	// a padding-type-reply the client did not ask for changes nothing: the tunnel stays padded, after Handshake too
	t.Run("unsolicited reply 0", func(t *testing.T) {
		server := startNaiveTestServer(t, false, certificate)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		t.Run("NegotiatePaddingType off", func(t *testing.T) {
			client := startRelayStyleClient(t, server, [][]byte{certificate.der}, nil)
			destination := M.ParseSocksaddrHostPort("unsolicited-padding-reply.test", 443)
			conn, err := client.DialContext(ctx, "tcp", destination)
			require.NoError(t, err)
			defer conn.Close()
			require.Empty(t, server.requestHeader(destination.String()).Values("Padding-Type-Request"))
			require.Equal(t, "0", conn.(cronet.NaiveConn).ResponseHeader().Get("Padding-Type-Reply"))
			for _, message := range messages {
				requireEcho(t, conn.(cronet.NaiveConn), message)
			}
		})

		t.Run("DialEarly", func(t *testing.T) {
			client := startRelayStyleClientWith(t, server, [][]byte{certificate.der}, func(options *cronet.NaiveClientOptions) {
				options.NegotiatePaddingType = true
			})
			destination := M.ParseSocksaddrHostPort("unsolicited-padding-reply.test", 8443)
			conn, err := client.DialEarly(ctx, destination)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.HandshakeContext(ctx))
			require.Empty(t, server.requestHeader(destination.String()).Values("Padding-Type-Request"))
			require.Equal(t, "0", conn.ResponseHeader().Get("Padding-Type-Reply"))
			for _, message := range messages {
				requireEcho(t, conn, message)
			}
		})
	})

	t.Run("not asked for", func(t *testing.T) {
		server := startNaiveTestServer(t, false, certificate)
		client := startRelayStyleClient(t, server, [][]byte{certificate.der}, nil)
		destination := M.ParseSocksaddrHostPort("padding-reply-0.test", 443)
		conn, err := client.DialContext(context.Background(), "tcp", destination)
		require.NoError(t, err)
		defer conn.Close()
		requireEcho(t, conn.(cronet.NaiveConn), "padded")
		require.Empty(t, server.requestHeader(destination.String()).Values("Padding-Type-Request"))
		require.Empty(t, server.unpaddedBytes(destination.String()))
	})
}
