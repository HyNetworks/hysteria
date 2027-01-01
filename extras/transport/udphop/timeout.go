package udphop

import (
	"errors"
	"math/rand"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"
)

const (
	silence    = time.Second            // writes without an answer for this long start a search
	firstDelay = 150 * time.Millisecond // before a search tries its first port
	fastDelay  = 20 * time.Millisecond  // between the ports of a search
	fastTries  = 100                    // ports of a search before it slows down
	slowDelay  = 2 * time.Second
	idle       = 10 * time.Second // a search ends this long after the last write
	maxTrying  = 64               // ports that may still answer
	maxKept    = 4                // ports that answered before
)

// timeoutConn stays on a local port that gets answers and looks for another one when they stop.
type timeoutConn struct {
	addr   net.Addr
	addrs  []net.Addr
	listen ListenUDPFunc
	readCh chan udpPacket
	done   chan struct{}
	wg     sync.WaitGroup
	bufs   sync.Pool

	mu            sync.Mutex
	cur           *socket
	others        []*socket // oldest first
	last          []byte    // repeated on every port that is tried
	waiting       time.Time // first write that got no answer
	lastWrite     time.Time
	writes        int // since waiting
	searching     bool
	searches      int
	readDeadline  time.Time
	writeDeadline time.Time
	readBuffer    int
	writeBuffer   int
}

type socket struct {
	net.PacketConn
	remote   net.Addr
	answered bool
}

// NewTimeoutPacketConn returns a connection that changes its local port when answers stop.
// The address may be a UDPHopAddr, every port then gets a random one of its addresses.
func NewTimeoutPacketConn(addr net.Addr, listen ListenUDPFunc) (net.PacketConn, error) {
	addrs := []net.Addr{addr}
	if a, ok := addr.(*UDPHopAddr); ok {
		var err error
		if addrs, err = a.addrs(); err != nil {
			return nil, err
		}
	}
	conn, err := listen()
	if err != nil {
		return nil, err
	}
	c := &timeoutConn{
		addr: addr, addrs: addrs, listen: listen, readCh: make(chan udpPacket, packetQueueSize), done: make(chan struct{}),
		cur:  &socket{PacketConn: conn, remote: addrs[rand.Intn(len(addrs))]},
		bufs: sync.Pool{New: func() any { return make([]byte, udpBufferSize) }},
	}
	c.wg.Add(1)
	go c.recv(c.cur)
	return c, nil
}

func (c *timeoutConn) closed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *timeoutConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	now := time.Now()
	// The last packet of a transfer often needs no answer, so a pause starts the count again.
	if c.waiting.IsZero() || c.cur.answered && now.Sub(c.lastWrite) > silence {
		c.waiting, c.writes = now, 0
	}
	c.writes++
	c.lastWrite = now
	c.last = append(c.last[:0], p...)
	silent := c.writes >= 3 && now.Sub(c.waiting) >= silence
	if !c.searching && (silent || !c.cur.answered) && !c.closed() {
		c.searching = true
		c.searches++
		c.wg.Add(1)
		go c.search(c.searches)
	}
	conn := c.cur
	c.mu.Unlock()
	return conn.WriteTo(p, conn.remote)
}

// search repeats the last packet from one port after another until any of them gets an answer.
func (c *timeoutConn) search(id int) {
	defer c.wg.Done()
	c.mu.Lock()
	known := slices.Clone(c.others)
	c.mu.Unlock()
	timer := time.NewTimer(firstDelay)
	defer timer.Stop()
	for tries := 1; ; tries++ {
		select {
		case <-c.done:
			return
		case <-timer.C:
		}
		c.mu.Lock()
		over := !c.searching || c.searches != id
		c.mu.Unlock()
		if over {
			return
		}
		var s *socket
		if n := len(known); n > 0 {
			s, known = known[n-1], known[:n-1]
		} else if conn, err := c.listen(); err == nil {
			s = &socket{PacketConn: conn, remote: c.addrs[rand.Intn(len(c.addrs))]}
			if !c.add(s) {
				_ = conn.Close()
				return
			}
		}
		c.mu.Lock()
		if !c.searching || time.Since(c.lastWrite) > idle {
			c.searching = false
			c.mu.Unlock()
			return
		}
		p := slices.Clone(c.last)
		c.mu.Unlock()
		if s != nil {
			_, _ = s.WriteTo(p, s.remote)
		}
		if tries < fastTries {
			timer.Reset(fastDelay)
		} else {
			timer.Reset(slowDelay)
		}
	}
}

// add starts to listen on a new port unless the search is over.
func (c *timeoutConn) add(s *socket) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.searching || c.closed() {
		return false
	}
	if c.readBuffer > 0 {
		_ = trySetReadBuffer(s.PacketConn, c.readBuffer)
	}
	if c.writeBuffer > 0 {
		_ = trySetWriteBuffer(s.PacketConn, c.writeBuffer)
	}
	_ = s.SetReadDeadline(c.readDeadline)
	_ = s.SetWriteDeadline(c.writeDeadline)
	c.others = append(c.others, s)
	c.trim(false, maxTrying)
	c.wg.Add(1)
	go c.recv(s)
	return true
}

// trim closes the oldest of the other ports with this state until at most limit are left.
func (c *timeoutConn) trim(answered bool, limit int) {
	n := 0
	for i := len(c.others) - 1; i >= 0; i-- {
		if s := c.others[i]; s.answered == answered {
			if n++; n > limit {
				_ = s.Close()
				c.others = slices.Delete(c.others, i, i+1)
			}
		}
	}
}

func (c *timeoutConn) answer(s *socket) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s.answered = true
	if c.searching {
		c.searching = false
		if s != c.cur {
			c.others = slices.DeleteFunc(c.others, func(o *socket) bool { return o == s })
			c.others = append(c.others, c.cur)
			c.cur = s
		}
		c.trim(false, 0)
		c.trim(true, maxKept)
	}
	if s == c.cur {
		c.waiting = time.Time{}
	}
}

func (c *timeoutConn) recv(s *socket) {
	defer c.wg.Done()
	for {
		buf := c.bufs.Get().([]byte)
		n, _, err := s.ReadFrom(buf)
		var netErr net.Error
		switch {
		case err == nil:
			c.answer(s)
		case c.closed() || errors.Is(err, net.ErrClosed):
			return
		case errors.As(err, &netErr) && netErr.Timeout():
		default:
			// A refused packet says nothing about the port, the server may be back soon.
			time.Sleep(firstDelay)
			continue
		}
		select {
		case c.readCh <- udpPacket{Buf: buf, N: n, Err: err}:
		case <-c.done:
			return
		}
	}
}

func (c *timeoutConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case r := <-c.readCh:
		if r.Err != nil {
			return 0, nil, r.Err
		}
		n := copy(p, r.Buf[:r.N])
		c.bufs.Put(r.Buf)
		return n, c.addr, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *timeoutConn) Close() error {
	c.mu.Lock()
	if c.closed() {
		c.mu.Unlock()
		return nil
	}
	close(c.done)
	for _, s := range append(c.others, c.cur) {
		_ = s.Close()
	}
	c.others = nil
	c.mu.Unlock()
	c.wg.Wait()
	return nil
}

func (c *timeoutConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur.LocalAddr()
}

func (c *timeoutConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *timeoutConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	for _, s := range c.others {
		_ = s.SetReadDeadline(t)
	}
	return c.cur.SetReadDeadline(t)
}

func (c *timeoutConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	for _, s := range c.others {
		_ = s.SetWriteDeadline(t)
	}
	return c.cur.SetWriteDeadline(t)
}

func (c *timeoutConn) SetReadBuffer(bytes int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readBuffer = bytes
	for _, s := range c.others {
		_ = trySetReadBuffer(s.PacketConn, bytes)
	}
	return trySetReadBuffer(c.cur.PacketConn, bytes)
}

func (c *timeoutConn) SetWriteBuffer(bytes int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeBuffer = bytes
	for _, s := range c.others {
		_ = trySetWriteBuffer(s.PacketConn, bytes)
	}
	return trySetWriteBuffer(c.cur.PacketConn, bytes)
}

func (c *timeoutConn) SyscallConn() (syscall.RawConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc, ok := c.cur.PacketConn.(syscall.Conn)
	if !ok {
		return nil, errors.New("not supported")
	}
	return sc.SyscallConn()
}
