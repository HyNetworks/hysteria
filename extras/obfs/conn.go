package obfs

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

var errObfsShortBuffer = errors.New("obfs: output buffer too short")

const (
	udpBufferSize = 2048 // QUIC packets are at most 1500 bytes long, so 2k should be more than enough

	oobReadBatchSize = 8 // must match quic-go's Linux batch size ceiling
	oobScratchSize   = 128
)

// obfuscator wraps a per-packet, length-preserving cipher.
// Obfuscate / Deobfuscate return the number of bytes written to out.
// If a packet is not valid, the methods should return 0.
type obfuscator interface {
	Obfuscate(in, out []byte) int
	Deobfuscate(in, out []byte) int
}

var (
	_ net.PacketConn    = (*obfsPacketConn)(nil)
	_ net.PacketConn    = (*obfsPacketConnUDP)(nil)
	_ udpLikePacketConn = (*obfsPacketConnUDP)(nil)
	_ udpMsgConn        = (*obfsPacketConnUDP)(nil)
	_ interface {
		ReadBatch(ms []ipv4.Message, flags int) (int, error)
	} = (*obfsPacketConnUDP)(nil)
)

type obfsPacketConn struct {
	Conn net.PacketConn
	Obfs obfuscator

	readBuf    []byte
	readMutex  sync.Mutex
	writeBuf   []byte
	writeMutex sync.Mutex
}

// udpLikePacketConn is the subset of *net.UDPConn methods that quic-go relies
// on for UDP-specific optimizations (DF/PMTU detection and recv/send buffer
// sizing). Anything that satisfies this interface — including a wrapper such
// as realm.PunchPacketConn that proxies these calls down to a *net.UDPConn —
// will keep those optimizations when wrapped in obfs.
type udpLikePacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

// udpMsgConn is implemented by *net.UDPConn (and compatible wrappers). It is
// the interface quic-go requires for its OOB/batch/GSO fast path.
type udpMsgConn interface {
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

// netUDPConn is a connection that is both a net.Conn and a net.PacketConn,
// such as *net.UDPConn. ipv4.NewPacketConn requires a net.Conn and would
// panic otherwise, so we only wrap connections satisfying this interface.
type netUDPConn interface {
	net.Conn
	net.PacketConn
}

// obfsPacketConnUDP is a special case of obfsPacketConn that wraps a
// UDP-flavored PacketConn. We pass additional methods through to quic-go to
// enable UDP-specific optimizations.
//
// In addition to the ReadFrom/WriteTo API, it implements quic-go's
// OOBCapablePacketConn and batchConn interfaces. Without these, quic-go falls
// back to its basicConn, which issues one syscall per packet and disables
// GSO, ECN and batched reads. With obfuscation enabled that is the common case
// on Linux, which makes the obfuscated path significantly more CPU-hungry.
type obfsPacketConnUDP struct {
	*obfsPacketConn
	UDPConn udpLikePacketConn

	// msgConn is non-nil when the underlying connection supports
	// ReadMsgUDP/WriteMsgUDP (e.g. *net.UDPConn).
	msgConn udpMsgConn

	// rawBatch is an ipv4.PacketConn wrapping the raw underlying socket for
	// batched reads (recvmmsg on Linux). It deliberately wraps the underlying
	// connection, not this wrapper, so syscalls hit the real socket directly.
	rawBatch *ipv4.PacketConn

	// Scratch state for ReadBatch. Protected by batchMu.
	batchMu   sync.Mutex
	batchMsgs []ipv4.Message
	batchBufs [][]byte

	// Scratch state for ReadMsgUDP / fallback reads. Protected by oobReadMu.
	oobReadMu  sync.Mutex
	oobReadBuf []byte
	oobReadOOB []byte

	// Scratch state for WriteMsgUDP. Protected by oobWriteMu.
	oobWriteMu  sync.Mutex
	oobWriteBuf []byte
}

// wrapPacketConn enables per-packet obfuscation on a net.PacketConn.
// The obfuscation is transparent to the caller - the n bytes returned by
// ReadFrom and WriteTo are the number of original bytes, not after
// obfuscation/deobfuscation.
func wrapPacketConn(conn net.PacketConn, ob obfuscator) net.PacketConn {
	opc := &obfsPacketConn{
		Conn:     conn,
		Obfs:     ob,
		readBuf:  make([]byte, udpBufferSize),
		writeBuf: make([]byte, udpBufferSize),
	}
	if udpConn, ok := conn.(udpLikePacketConn); ok {
		u := &obfsPacketConnUDP{
			obfsPacketConn: opc,
			UDPConn:        udpConn,
		}
		if msgConn, ok := conn.(udpMsgConn); ok {
			u.msgConn = msgConn
		}
		if rawConn, ok := conn.(netUDPConn); ok {
			u.rawBatch = ipv4.NewPacketConn(rawConn)
		}
		return u
	} else {
		return opc
	}
}

func (c *obfsPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		c.readMutex.Lock()
		n, addr, err = c.Conn.ReadFrom(c.readBuf)
		if n <= 0 {
			c.readMutex.Unlock()
			return n, addr, err
		}
		n = c.Obfs.Deobfuscate(c.readBuf[:n], p)
		c.readMutex.Unlock()
		if n > 0 || err != nil {
			return n, addr, err
		}
		// Invalid packet, try again
	}
}

func (c *obfsPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.writeMutex.Lock()
	nn := c.Obfs.Obfuscate(p, c.writeBuf)
	_, err = c.Conn.WriteTo(c.writeBuf[:nn], addr)
	c.writeMutex.Unlock()
	if err == nil {
		n = len(p)
	}
	return n, err
}

func (c *obfsPacketConn) Close() error {
	return c.Conn.Close()
}

func (c *obfsPacketConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

func (c *obfsPacketConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(t)
}

func (c *obfsPacketConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

func (c *obfsPacketConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(t)
}

// UDP-specific methods below

func (c *obfsPacketConnUDP) SetReadBuffer(bytes int) error {
	return c.UDPConn.SetReadBuffer(bytes)
}

func (c *obfsPacketConnUDP) SetWriteBuffer(bytes int) error {
	return c.UDPConn.SetWriteBuffer(bytes)
}

func (c *obfsPacketConnUDP) SyscallConn() (syscall.RawConn, error) {
	return c.UDPConn.SyscallConn()
}

// ReadMsgUDP reads one datagram from the underlying UDP socket, deobfuscates
// it, and writes the unwrapped payload into b. OOB control messages are passed
// through unchanged.
func (c *obfsPacketConnUDP) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	c.oobReadMu.Lock()
	defer c.oobReadMu.Unlock()

	if len(c.oobReadBuf) < udpBufferSize {
		c.oobReadBuf = make([]byte, udpBufferSize)
	}
	if c.msgConn != nil && len(c.oobReadOOB) < oobScratchSize {
		c.oobReadOOB = make([]byte, oobScratchSize)
	}
	for {
		var rawN int
		if c.msgConn != nil {
			var rawOOBn int
			rawN, rawOOBn, flags, addr, err = c.msgConn.ReadMsgUDP(c.oobReadBuf, c.oobReadOOB)
			if err != nil {
				return 0, 0, 0, nil, err
			}
			if rawOOBn > len(oob) {
				rawOOBn = len(oob)
			}
			if rawOOBn > 0 {
				copy(oob, c.oobReadOOB[:rawOOBn])
			}
			oobn = rawOOBn
		} else {
			var na net.Addr
			rawN, na, err = c.UDPConn.ReadFrom(c.oobReadBuf)
			if err != nil {
				return 0, 0, 0, nil, err
			}
			addr, _ = na.(*net.UDPAddr)
			oobn = 0
		}
		if rawN <= smSaltLen {
			continue
		}
		need := rawN - smSaltLen
		if need > len(b) {
			// Unwrapped datagram does not fit the caller's buffer; drop it.
			continue
		}
		got := c.Obfs.Deobfuscate(c.oobReadBuf[:rawN], b[:need])
		if got <= 0 {
			continue
		}
		return got, oobn, flags, addr, nil
	}
}

// ReadBatch implements quic-go's internal batchConn interface. On Linux,
// quic-go calls this to read up to 8 datagrams with a single recvmmsg syscall.
func (c *obfsPacketConnUDP) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	c.batchMu.Lock()
	defer c.batchMu.Unlock()

	if c.rawBatch == nil {
		// Underlying connection is not a net.Conn (so we cannot use
		// recvmmsg); read a single datagram through ReadMsgUDP instead.
		n, oobn, fl, addr, err := c.ReadMsgUDP(ms[0].Buffers[0], ms[0].OOB)
		if err != nil {
			return 0, err
		}
		ms[0].N = n
		ms[0].NN = oobn
		ms[0].Flags = fl
		ms[0].Addr = addr
		return 1, nil
	}

	if len(c.batchMsgs) < oobReadBatchSize {
		c.batchMsgs = make([]ipv4.Message, oobReadBatchSize)
		c.batchBufs = make([][]byte, oobReadBatchSize)
		for i := range c.batchMsgs {
			buf := make([]byte, udpBufferSize)
			c.batchBufs[i] = buf
			c.batchMsgs[i].Buffers = [][]byte{buf}
			c.batchMsgs[i].OOB = make([]byte, oobScratchSize)
		}
	}

	nWant := len(ms)
	if nWant > len(c.batchMsgs) {
		nWant = len(c.batchMsgs)
	}
	for {
		scratch := c.batchMsgs[:nWant]
		for i := range scratch {
			scratch[i].Buffers[0] = c.batchBufs[i][:udpBufferSize]
			scratch[i].OOB = scratch[i].OOB[:cap(scratch[i].OOB)]
			scratch[i].N = 0
			scratch[i].NN = 0
			scratch[i].Addr = nil
			scratch[i].Flags = 0
		}
		n, err := c.rawBatch.ReadBatch(scratch, flags)
		if err != nil {
			return 0, err
		}
		if n <= 0 {
			// No datagram read without an error; avoid spinning.
			return 0, nil
		}
		out := 0
		for i := 0; i < n && out < len(ms); i++ {
			sm := &scratch[i]
			if sm.N <= smSaltLen {
				continue
			}
			need := sm.N - smSaltLen
			dst := ms[out].Buffers[0]
			if need > len(dst) {
				// Cannot fit the unwrapped datagram; drop it like ReadMsgUDP does.
				continue
			}
			got := c.Obfs.Deobfuscate(sm.Buffers[0][:sm.N], dst[:need])
			if got <= 0 {
				continue
			}
			ms[out].N = got
			if len(ms[out].OOB) > 0 && sm.NN > 0 {
				nn := sm.NN
				if nn > len(ms[out].OOB) {
					nn = len(ms[out].OOB)
				}
				ms[out].NN = copy(ms[out].OOB, sm.OOB[:nn])
			} else {
				ms[out].NN = 0
			}
			ms[out].Addr = sm.Addr
			ms[out].Flags = sm.Flags
			out++
		}
		if out > 0 {
			return out, nil
		}
		// All received datagrams were invalid; read another batch.
	}
}

// WriteMsgUDP obfuscates p and writes it to addr. If oob carries a UDP_SEGMENT
// control message (UDP GSO), p is a batch of QUIC packets of size gsoSize; each
// segment is obfuscated independently (each gets its own salt) and the GSO
// segment size is increased by smSaltLen before transmitting.
//
// When the underlying conn has no WriteMsgUDP, a GSO batch is sent as
// individual datagrams. When it does, GSO errors are returned unchanged so
// quic-go can detect them (IsGSOError), disable GSO and resend the segments
// itself.
func (c *obfsPacketConnUDP) WriteMsgUDP(p, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c.oobWriteMu.Lock()
	defer c.oobWriteMu.Unlock()

	segSize, patchedOOB, strippedOOB, isGSO := splitGSOOOB(oob)
	if isGSO && segSize > 0 && len(p) > segSize {
		segStride := segSize + smSaltLen
		numSeg := (len(p) + segSize - 1) / segSize
		total := len(p) + numSeg*smSaltLen
		out := c.makeOOBWriteBuf(total)
		for i := 0; i < numSeg; i++ {
			start := i * segSize
			end := start + segSize
			if end > len(p) {
				end = len(p)
			}
			dstStart := i * segStride
			if c.Obfs.Obfuscate(p[start:end], out[dstStart:total]) != end-start+smSaltLen {
				return 0, 0, errObfsShortBuffer
			}
		}
		if c.msgConn != nil {
			if _, _, err := c.msgConn.WriteMsgUDP(out[:total], patchedOOB, addr); err != nil {
				return 0, 0, err
			}
			return len(p), len(oob), nil
		}
		// Underlying conn has no WriteMsgUDP; never send the concatenated
		// GSO buffer as a single datagram. Send each segment separately.
		if err := c.writeGSOSegmentsIndividually(out, segSize, numSeg, strippedOOB, addr); err != nil {
			return 0, 0, err
		}
		return len(p), len(oob), nil
	}

	// Single datagram. If a caller passed a UDP_SEGMENT cmsg for a single
	// segment, strip it: after adding our 8-byte salt the payload length no
	// longer matches the original segment size and the kernel would split
	// the obfuscated packet in the wrong place.
	if isGSO {
		oob = strippedOOB
	}
	out := c.makeOOBWriteBuf(len(p) + smSaltLen)
	m := c.Obfs.Obfuscate(p, out)
	if m != len(p)+smSaltLen {
		return 0, 0, errObfsShortBuffer
	}
	if c.msgConn != nil {
		if _, _, werr := c.msgConn.WriteMsgUDP(out[:m], oob, addr); werr != nil {
			return 0, 0, werr
		}
		return len(p), len(oob), nil
	}
	if _, werr := c.UDPConn.WriteTo(out[:m], addr); werr != nil {
		return 0, 0, werr
	}
	return len(p), len(oob), nil
}

func (c *obfsPacketConnUDP) makeOOBWriteBuf(n int) []byte {
	if cap(c.oobWriteBuf) < n {
		c.oobWriteBuf = make([]byte, n)
	} else {
		c.oobWriteBuf = c.oobWriteBuf[:n]
	}
	return c.oobWriteBuf
}

// writeGSOSegmentsIndividually sends already-obfuscated GSO segments one by
// one. The UDP_SEGMENT cmsg has been removed from strippedOOB; other cmsgs
// (e.g. ECN) are preserved.
func (c *obfsPacketConnUDP) writeGSOSegmentsIndividually(out []byte, segSize, numSeg int, strippedOOB []byte, addr *net.UDPAddr) error {
	segStride := segSize + smSaltLen
	for i := 0; i < numSeg; i++ {
		start := i * segStride
		end := start + segStride
		if i == numSeg-1 || end > len(out) {
			end = len(out)
		}
		seg := out[start:end]
		var err error
		if c.msgConn != nil {
			_, _, err = c.msgConn.WriteMsgUDP(seg, strippedOOB, addr)
		} else {
			_, err = c.UDPConn.WriteTo(seg, addr)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
