//go:build darwin || linux

package self_test

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
	"github.com/quic-go/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

type mtuLimitedConn struct {
	*simnet.SimConn
}

var _ udp.Conn = &mtuLimitedConn{}

func (c *mtuLimitedConn) WritePacket(b []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	if len(b) > protocol.MinInitialPacketSize {
		return 0, syscall.EMSGSIZE
	}
	return c.SimConn.WritePacket(b, addr, oob, gsoSize, ecn)
}

func TestHandshakePacketSizeFallback(t *testing.T) {
	for _, initialSize := range []uint16{0, protocol.InitialPacketSize} {
		t.Run(strconv.Itoa(int(initialSize)), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientConn, serverConn, closeFn := newSimnetLink(t, 10*time.Millisecond)
				defer closeFn(t)

				config := getQuicConfig(&quic.Config{
					Versions:                []quic.Version{version},
					InitialPacketSize:       initialSize,
					DisablePathMTUDiscovery: true,
				})
				ln, err := quic.Listen(&mtuLimitedConn{SimConn: serverConn}, getTLSConfig(), config)
				require.NoError(t, err)
				defer ln.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				client, err := quic.Dial(ctx, &mtuLimitedConn{SimConn: clientConn}, ln.Addr(), getTLSClientConfig(), config)
				if initialSize != 0 {
					require.ErrorContains(t, err, syscall.EMSGSIZE.Error())
					return
				}
				require.NoError(t, err)
				defer client.CloseWithError(0, "")
				server, err := ln.Accept(ctx)
				require.NoError(t, err)
				defer server.CloseWithError(0, "")
			})
		})
	}
}

type mtuBlackholeConn struct {
	*simnet.SimConn
	dropped atomic.Bool
}

func (c *mtuBlackholeConn) WritePacket(b []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	// A downstream 1280-byte IPv4 link drops oversized datagrams without a local write error.
	if len(b) > 1280-20-8 {
		c.dropped.Store(true)
		return len(b), nil
	}
	return c.SimConn.WritePacket(b, addr, oob, gsoSize, ecn)
}

func TestServerHandshakeMTUBlackhole(t *testing.T) {
	for _, initialSize := range []uint16{0, protocol.InitialPacketSize} {
		t.Run(strconv.Itoa(int(initialSize)), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientConn, serverConn, closeFn := newSimnetLink(t, 10*time.Millisecond)
				defer closeFn(t)

				path := &mtuBlackholeConn{SimConn: serverConn}
				ln, err := quic.Listen(path, getTLSConfig(), getQuicConfig(&quic.Config{
					Versions:                []quic.Version{version},
					InitialPacketSize:       initialSize,
					DisablePathMTUDiscovery: true,
				}))
				require.NoError(t, err)
				defer ln.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				client, err := quic.Dial(ctx, clientConn, ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
					Versions:                []quic.Version{version},
					InitialPacketSize:       protocol.MinInitialPacketSize,
					DisablePathMTUDiscovery: true,
				}))
				require.True(t, path.dropped.Load())
				if initialSize != 0 {
					// An explicit 1280-byte floor prevents the fallback.
					require.ErrorIs(t, err, context.DeadlineExceeded)
					return
				}
				require.NoError(t, err)
				defer client.CloseWithError(0, "")
				server, err := ln.Accept(ctx)
				require.NoError(t, err)
				defer server.CloseWithError(0, "")
			})
		})
	}
}
