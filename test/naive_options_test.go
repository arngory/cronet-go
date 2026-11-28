package test

import (
	"context"
	"crypto/tls"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	cronet "github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// TestNaiveNoPostQuantum: with NoPostQuantum the ClientHellos of the engine offer no X25519MLKEM768 (0x11EC) among
// their supported groups; without it they do. Over HTTP/2, where Go's TLS server sees the ClientHello.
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
				require.Equal(t, !noPostQuantum, slices.Contains(curves, tls.X25519MLKEM768), "supported groups %v", curves)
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
