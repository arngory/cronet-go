package test

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cronet "github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// TestNaiveHalfCloseLinger: with NaiveClientOptions.HalfCloseLinger a tunnel whose client's side CloseWrite ended is
// reset once the server has sent nothing for that long, over HTTP/2 and HTTP/3: the read fails with
// ErrHalfCloseLinger and the server sees the stream go. An answer that keeps coming, however slowly, is read to its
// end; and a tunnel never half-closed stays, however long nothing comes.
func TestNaiveHalfCloseLinger(t *testing.T) {
	require.NoError(t, cronet.CheckExactServerCertificatesSupport())
	certificate := validSelfSignedCertificate(t, "half-close-linger")
	const linger = 600 * time.Millisecond

	for _, transport := range naiveTestTransports {
		t.Run(transport.name, func(t *testing.T) {
			server := startNaiveTestServer(t, transport.quic, certificate)
			server.trickleEvery = linger / 2
			client := startRelayStyleClientWith(t, server, [][]byte{certificate.der}, func(options *cronet.NaiveClientOptions) {
				options.HalfCloseLinger = linger
			})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			open := func(t *testing.T, host string) cronet.NaiveConn {
				return openLingerTunnel(t, ctx, client, host)
			}

			t.Run("a server that takes the end and stays silent", func(t *testing.T) {
				conn := open(t, "linger-silent.test")
				require.NoError(t, conn.CloseWrite())
				ended := time.Now()
				_, err := conn.Read(make([]byte, 16))
				require.ErrorIs(t, err, cronet.ErrHalfCloseLinger)
				require.GreaterOrEqual(t, time.Since(ended), linger)
				require.Less(t, time.Since(ended), 10*linger)
				select {
				case <-server.streamGone("linger-silent.test:443"):
				case <-time.After(10 * time.Second):
					t.Fatal("the server still has the stream")
				}
				require.ErrorIs(t, server.requestEnd("linger-silent.test:443"), io.EOF, "the request's end came first")
			})

			t.Run("an answer that trickles", func(t *testing.T) {
				conn := open(t, "linger-trickle.test")
				require.NoError(t, conn.CloseWrite())
				started := time.Now()
				rest, err := io.ReadAll(conn)
				require.NoError(t, err)
				require.Len(t, rest, lingerTrickles)
				require.Greater(t, time.Since(started), 2*linger, "the answer went on past the linger")
			})

			t.Run("a tunnel never half-closed", func(t *testing.T) {
				conn := open(t, "linger-open.test")
				time.Sleep(3 * linger)
				_, err := conn.Write([]byte("again"))
				require.NoError(t, err)
				echo := make([]byte, len("again"))
				_, err = io.ReadFull(conn, echo)
				require.NoError(t, err)
				require.Equal(t, "again", string(echo))
			})
		})
	}
}

// TestNaiveHalfCloseLingerReading: the linger's time runs only while the app reads, over HTTP/2 and HTTP/3. An answer
// the server sent while the app was not reading waits in the library's buffers, however long the app takes to come
// for it: it is read whole, to its end. A server that sends nothing while a read waits has the stream cut after the
// linger, counted from that read. Where the answer comes as the linger runs out, either the answer is read whole or
// the stream is cut no sooner than the linger, and what was read of the answer before the cut is the answer's start.
// SetHalfCloseLinger after CloseWrite turns the linger off (zero or less) or on (from the call).
func TestNaiveHalfCloseLingerReading(t *testing.T) {
	require.NoError(t, cronet.CheckExactServerCertificatesSupport())
	certificate := validSelfSignedCertificate(t, "half-close-linger-reading")
	const linger = 300 * time.Millisecond
	answer := strings.Repeat(".", lingerTrickles)

	for _, transport := range naiveTestTransports {
		t.Run(transport.name, func(t *testing.T) {
			server := startNaiveTestServer(t, transport.quic, certificate)
			client := startRelayStyleClientWith(t, server, [][]byte{certificate.der}, func(options *cronet.NaiveClientOptions) {
				options.HalfCloseLinger = linger
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			open := func(t *testing.T, client *cronet.NaiveClient, host string) cronet.NaiveConn {
				return openLingerTunnel(t, ctx, client, host)
			}

			t.Run("an answer the app is slow to read", func(t *testing.T) {
				conn := open(t, client, "linger-answer-0.test")
				require.NoError(t, conn.CloseWrite())
				// the server sends its answer and its end at once; the app comes for them three lingers later
				time.Sleep(3 * linger)
				read, err := io.ReadAll(conn)
				require.NoError(t, err, "read %d bytes", len(read))
				require.Equal(t, answer, string(read))
			})

			for _, pause := range []time.Duration{linger / 2, 3 * linger / 2} {
				t.Run("a byte read every "+pause.String(), func(t *testing.T) {
					conn := open(t, client, "linger-answer-0.test")
					require.NoError(t, conn.CloseWrite())
					one := make([]byte, 1)
					for i := range lingerTrickles {
						time.Sleep(pause)
						n, err := conn.Read(one)
						require.NoError(t, err, "byte %d", i)
						require.Equal(t, 1, n)
						require.Equal(t, byte('.'), one[0])
					}
					time.Sleep(pause)
					n, err := conn.Read(one)
					require.Zero(t, n)
					require.ErrorIs(t, err, io.EOF)
				})
			}

			t.Run("a silent server read after a while", func(t *testing.T) {
				conn := open(t, client, "linger-silent-late.test")
				require.NoError(t, conn.CloseWrite())
				time.Sleep(2 * linger)
				reading := time.Now()
				_, err := conn.Read(make([]byte, 16))
				require.ErrorIs(t, err, cronet.ErrHalfCloseLinger)
				require.GreaterOrEqual(t, time.Since(reading), linger, "cut before the read waited a linger")
				require.Less(t, time.Since(reading), 10*linger)
				select {
				case <-server.streamGone("linger-silent-late.test:443"):
				case <-time.After(10 * time.Second):
					t.Fatal("the server still has the stream")
				}
			})

			t.Run("the linger running out as the answer comes", func(t *testing.T) {
				// the server answers δ after a linger from the request's end, which reaches it as the read starts: the
				// answer reaches the client about as the linger runs out there, a little before or a little after.
				// Each δ has a tunnel of its own, all at once.
				var whole, cut atomic.Int32
				t.Cleanup(func() { t.Logf("read whole %d, cut %d", whole.Load(), cut.Load()) })
				deltas := []time.Duration{-linger / 2, linger / 2}
				for delta := -3 * time.Millisecond; delta <= time.Millisecond; delta += 250 * time.Microsecond {
					deltas = append(deltas, delta)
				}
				for _, delta := range deltas {
					t.Run("δ "+delta.String(), func(t *testing.T) {
						t.Parallel()
						host := "linger-answer-" + strconv.FormatInt((linger+delta).Microseconds(), 10) + ".test"
						conn := open(t, client, host)
						require.NoError(t, conn.CloseWrite())
						reading := time.Now()
						read, err := io.ReadAll(conn)
						waited := time.Since(reading)
						require.True(t, strings.HasPrefix(answer, string(read)), "read %q", read)
						if err == nil {
							require.Equal(t, answer, string(read), "an end after a part of the answer")
							whole.Add(1)
						} else {
							require.ErrorIs(t, err, cronet.ErrHalfCloseLinger)
							require.GreaterOrEqual(t, waited, linger, "cut before the read waited a linger")
							cut.Add(1)
						}
						switch delta {
						case -linger / 2:
							require.NoError(t, err, "an answer well within the linger")
						case linger / 2:
							require.ErrorIs(t, err, cronet.ErrHalfCloseLinger, "an answer well after the linger")
							require.Empty(t, read)
						}
					})
				}
			})

			t.Run("a linger turned off after CloseWrite", func(t *testing.T) {
				for _, off := range []time.Duration{0, -linger} {
					host := "linger-silent-off" + strconv.Itoa(int(off.Milliseconds())) + ".test"
					conn := open(t, client, host)
					require.NoError(t, conn.CloseWrite())
					bidirectionalOf(t, conn).SetHalfCloseLinger(off)
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*linger)))
					_, err := conn.Read(make([]byte, 16))
					require.ErrorIs(t, err, os.ErrDeadlineExceeded, "linger %v", off)
					require.NotErrorIs(t, err, cronet.ErrHalfCloseLinger, "linger %v", off)
				}
			})

			t.Run("a linger set after CloseWrite", func(t *testing.T) {
				plain := startRelayStyleClient(t, server, [][]byte{certificate.der}, nil)
				conn := open(t, plain, "linger-silent-on.test")
				require.NoError(t, conn.CloseWrite())
				time.Sleep(linger)
				set := time.Now()
				bidirectionalOf(t, conn).SetHalfCloseLinger(linger)
				_, err := conn.Read(make([]byte, 16))
				require.ErrorIs(t, err, cronet.ErrHalfCloseLinger)
				require.GreaterOrEqual(t, time.Since(set), linger)
				require.Less(t, time.Since(set), 10*linger)
			})
		})
	}
}

// openLingerTunnel dials host through client, writes a request and reads its echo back. Its reads have a deadline far
// off: a linger that does not cut fails the test instead of hanging it.
func openLingerTunnel(t *testing.T, ctx context.Context, client *cronet.NaiveClient, host string) cronet.NaiveConn {
	t.Helper()
	conn, err := client.DialEarly(ctx, M.ParseSocksaddrHostPort(host, 443))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(20*time.Second)))
	_, err = conn.Write([]byte("request"))
	require.NoError(t, err)
	echo := make([]byte, len("request"))
	_, err = io.ReadFull(conn, echo)
	require.NoError(t, err)
	require.Equal(t, "request", string(echo))
	return conn
}

// bidirectionalOf returns the stream under a naive tunnel: the last of its upstreams.
func bidirectionalOf(t *testing.T, conn cronet.NaiveConn) *cronet.BidirectionalConn {
	t.Helper()
	var layer any = conn
	for {
		if stream, ok := layer.(*cronet.BidirectionalConn); ok {
			return stream
		}
		upstream, ok := layer.(interface{ Upstream() any })
		require.True(t, ok, "%T has no upstream", layer)
		layer = upstream.Upstream()
	}
}
