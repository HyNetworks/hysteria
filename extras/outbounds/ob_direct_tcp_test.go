package outbounds

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// listenEcho starts a TCP echo server on the given loopback address and
// returns its port. It skips the test if the address family is unavailable.
func listenEcho(t *testing.T, network, addr string) uint16 {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("cannot listen on %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

// assertEcho writes through conn and expects the echo server to answer.
func assertEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := conn.Write([]byte("hello"))
	require.NoError(t, err)
	buf := make([]byte, 5)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buf))
}

// In auto mode with both addresses resolved, a family that cannot connect
// must not be picked over one that can. With fast open, the dial itself is
// deferred to the first write, so this also covers the fallback at that point
// (https://github.com/apernet/hysteria/issues/1308).
func TestDirectOutboundTCPDualStackFallback(t *testing.T) {
	for _, fastOpen := range []bool{false, true} {
		name := "normal"
		if fastOpen {
			name = "fastOpen"
		}
		t.Run(name, func(t *testing.T) {
			t.Run("only IPv4 reachable", func(t *testing.T) {
				port := listenEcho(t, "tcp4", "127.0.0.1:0")
				testDualStackFallback(t, fastOpen, port)
			})
			t.Run("only IPv6 reachable", func(t *testing.T) {
				port := listenEcho(t, "tcp6", "[::1]:0")
				testDualStackFallback(t, fastOpen, port)
			})
		})
	}
}

func testDualStackFallback(t *testing.T, fastOpen bool, port uint16) {
	t.Helper()
	ob, err := NewDirectOutboundWithOptions(DirectOutboundOptions{
		Mode:     DirectOutboundModeAuto,
		FastOpen: fastOpen,
	})
	require.NoError(t, err)
	// Only one of the two addresses has a listener on this port; the other
	// refuses the connection. Repeat to make sure the outcome is not a race.
	for i := 0; i < 20; i++ {
		conn, err := ob.TCP(&AddrEx{
			Host: "dual.example.com",
			Port: port,
			ResolveInfo: &ResolveInfo{
				IPv4: net.ParseIP("127.0.0.1"),
				IPv6: net.ParseIP("::1"),
			},
		})
		require.NoError(t, err)
		assertEcho(t, conn)
		_ = conn.Close()
	}
}

func TestDirectOutboundTCPDualStackBothFail(t *testing.T) {
	// Reserve a port on both families, then close it so nothing listens there.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()

	for _, fastOpen := range []bool{false, true} {
		ob, err := NewDirectOutboundWithOptions(DirectOutboundOptions{
			Mode:     DirectOutboundModeAuto,
			FastOpen: fastOpen,
		})
		require.NoError(t, err)
		conn, err := ob.TCP(&AddrEx{
			Host: "dual.example.com",
			Port: port,
			ResolveInfo: &ResolveInfo{
				IPv4: net.ParseIP("127.0.0.1"),
				IPv6: net.ParseIP("::1"),
			},
		})
		if err == nil {
			// Fast open defers the dial: the error must surface on the first
			// write, and the connection must then be unusable.
			require.True(t, fastOpen, "expected dial error without fast open")
			_, err = conn.Write([]byte("hello"))
			require.Error(t, err)
			_, err = conn.Read(make([]byte, 1))
			require.ErrorIs(t, err, net.ErrClosed)
			_ = conn.Close()
		}
	}
}
