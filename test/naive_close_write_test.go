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

// TestNaiveCloseWrite: CloseWrite ends the client's side of a tunnel and leaves the server's open, over HTTP/2 and
// HTTP/3. The server reads the request to its end (not a stream that broke off, as after Close) and its answer is
// still read, to its own end. A tunnel nothing was written to carries its CONNECT all the same.
func TestNaiveCloseWrite(t *testing.T) {
	require.NoError(t, cronet.CheckExactServerCertificatesSupport())
	certificate := validSelfSignedCertificate(t, "half-close")

	for _, transport := range naiveTestTransports {
		t.Run(transport.name, func(t *testing.T) {
			server := startNaiveTestServer(t, transport.quic, certificate)
			client := startRelayStyleClient(t, server, [][]byte{certificate.der}, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			t.Run("the answer after the request's end", func(t *testing.T) {
				destination := M.ParseSocksaddrHostPort("half-close.test", 443)
				conn, err := client.DialEarly(ctx, destination)
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
				_, err = conn.Write([]byte("request"))
				require.NoError(t, err)
				require.NoError(t, conn.CloseWrite())

				// the server echoes what it read and ends the stream where the request ended
				answer, err := io.ReadAll(conn)
				require.NoError(t, err)
				require.Equal(t, "request", string(answer))
				require.ErrorIs(t, server.requestEnd(destination.String()), io.EOF)

				_, err = conn.Write([]byte("more"))
				require.Error(t, err, "a write after CloseWrite")
				require.NoError(t, conn.CloseWrite(), "a second CloseWrite")
			})

			t.Run("a write after the end, the stream still open", func(t *testing.T) {
				destination := M.ParseSocksaddrHostPort("ended-write.test", 443)
				conn, err := client.DialEarly(ctx, destination)
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
				require.NoError(t, conn.CloseWrite())
				_, err = conn.Write([]byte("more"))
				require.ErrorIs(t, err, io.ErrClosedPipe)
			})

			t.Run("nothing written", func(t *testing.T) {
				destination := M.ParseSocksaddrHostPort("connect-and-close.test", 443)
				conn, err := client.DialEarly(ctx, destination)
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
				require.NoError(t, conn.CloseWrite())

				answer, err := io.ReadAll(conn)
				require.NoError(t, err)
				require.Empty(t, answer)
				require.NotNil(t, server.requestHeader(destination.String()), "the CONNECT did not arrive")
				require.ErrorIs(t, server.requestEnd(destination.String()), io.EOF)
			})
		})
	}
}
