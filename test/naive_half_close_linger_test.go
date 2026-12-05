package test

import (
	"context"
	"io"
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
				conn, err := client.DialEarly(ctx, M.ParseSocksaddrHostPort(host, 443))
				require.NoError(t, err)
				t.Cleanup(func() { conn.Close() })
				_, err = conn.Write([]byte("request"))
				require.NoError(t, err)
				echo := make([]byte, len("request"))
				_, err = io.ReadFull(conn, echo)
				require.NoError(t, err)
				require.Equal(t, "request", string(echo))
				return conn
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
