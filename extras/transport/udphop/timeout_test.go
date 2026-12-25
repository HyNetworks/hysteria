package udphop

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// pathServer echoes datagrams, but only those of client ports whose path works.
type pathServer struct {
	net.PacketConn

	mu    sync.Mutex
	every int // one port in every works
	works map[string]bool
	last  string // last port that got an answer
	dead  bool
}

func newPathServer(t *testing.T, every int) *pathServer {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	s := &pathServer{PacketConn: pc, every: every, works: make(map[string]bool)}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, udpBufferSize)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if s.passes(from.String()) {
				pc.WriteTo(buf[:n], from)
			}
		}
	}()
	return s
}

func (s *pathServer) passes(port string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	works, seen := s.works[port]
	if !seen {
		works = len(s.works)%s.every == s.every-1
		s.works[port] = works
	}
	if works && !s.dead {
		s.last = port
		return true
	}
	return false
}

func (s *pathServer) setDead(dead bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dead = dead
}

func (s *pathServer) breakLast() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.works[s.last] = false
}

func (s *pathServer) ports() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.works)
}

func dialTimeout(t *testing.T, addr net.Addr) net.PacketConn {
	c, err := NewTimeoutPacketConn(addr, func() (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") })
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

// ask repeats a datagram like a retransmission until it is answered and returns how long that took.
func ask(t *testing.T, c net.PacketConn, addr net.Addr, limit time.Duration) time.Duration {
	t.Helper()
	start, buf := time.Now(), make([]byte, 16)
	for time.Since(start) < limit {
		_, err := c.WriteTo([]byte("ping"), addr)
		require.NoError(t, err)
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := c.ReadFrom(buf); err == nil {
			return time.Since(start)
		}
	}
	t.Fatalf("no answer in %v", limit)
	return 0
}

func TestTimeoutKeepsWorkingPort(t *testing.T) {
	t.Parallel()
	s := newPathServer(t, 1)
	c := dialTimeout(t, s.LocalAddr())
	for range 5 {
		ask(t, c, s.LocalAddr(), time.Second)
		time.Sleep(silence / 2)
	}
	// A packet that needs no answer is no silence, not even after a pause.
	s.setDead(true)
	c.WriteTo([]byte("last"), s.LocalAddr())
	time.Sleep(silence + firstDelay)
	s.setDead(false)
	ask(t, c, s.LocalAddr(), time.Second)
	require.Equal(t, 1, s.ports())
}

func TestTimeoutFindsPort(t *testing.T) {
	t.Parallel()
	s := newPathServer(t, 25)
	c := dialTimeout(t, s.LocalAddr())
	if d := ask(t, c, s.LocalAddr(), 5*time.Second); d > 2*time.Second {
		t.Errorf("first answer after %v", d)
	}
	// Answers to repeated datagrams may still arrive.
	for err := error(nil); err == nil; {
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _, err = c.ReadFrom(make([]byte, 16))
	}
	n := s.ports()
	s.breakLast()
	d := ask(t, c, s.LocalAddr(), 5*time.Second)
	if d > 4*time.Second {
		t.Errorf("answer after %v without a path", d)
	}
	require.Greater(t, s.ports(), n)
	t.Logf("%d ports, then %d more in %v", n, s.ports()-n, d)
}

func TestTimeoutUsesHopAddresses(t *testing.T) {
	t.Parallel()
	s := newPathServer(t, 5)
	addr, err := ResolveUDPHopAddr(s.LocalAddr().String())
	require.NoError(t, err)
	ask(t, dialTimeout(t, addr), addr, 5*time.Second)
}

type bufferConn struct {
	net.PacketConn
	read, write int
}

func (c *bufferConn) SetReadBuffer(n int) error  { c.read = n; return nil }
func (c *bufferConn) SetWriteBuffer(n int) error { c.write = n; return nil }

func TestTimeoutKeepsBufferSizes(t *testing.T) {
	t.Parallel()
	s := newPathServer(t, 3)
	var conns []*bufferConn
	c, err := NewTimeoutPacketConn(s.LocalAddr(), func() (net.PacketConn, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		conns = append(conns, &bufferConn{PacketConn: pc})
		return conns[len(conns)-1], err
	})
	require.NoError(t, err)
	require.NoError(t, c.(*timeoutConn).SetReadBuffer(1000))
	require.NoError(t, c.(*timeoutConn).SetWriteBuffer(2000))
	ask(t, c, s.LocalAddr(), 5*time.Second)
	require.NoError(t, c.Close())
	require.GreaterOrEqual(t, len(conns), 3)
	for _, b := range conns {
		require.Equal(t, 1000, b.read)
		require.Equal(t, 2000, b.write)
	}
}

func TestTimeoutLimitsSearch(t *testing.T) {
	t.Parallel()
	s := newPathServer(t, 1)
	s.setDead(true)
	c := dialTimeout(t, s.LocalAddr())
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		c.WriteTo([]byte("ping"), s.LocalAddr())
		time.Sleep(200 * time.Millisecond)
	}
	n := s.ports()
	require.LessOrEqual(t, n, fastTries+2)
	c.Close()
	time.Sleep(10 * fastDelay)
	require.Equal(t, n, s.ports(), "the search goes on after Close")
	t.Logf("%d ports in 3 s", n)
}
