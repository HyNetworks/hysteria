//go:build linux

package obfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func makeCmsg(level, typ int32, data []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(data)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = level
	h.Type = typ
	h.SetLen(unix.CmsgLen(len(data)))
	copy(b[unix.CmsgLen(0):], data)
	return b
}

func makeSegmentOOB(segSize int) []byte {
	data := make([]byte, 2)
	binary.NativeEndian.PutUint16(data, uint16(segSize))
	return makeCmsg(unix.IPPROTO_UDP, unix.UDP_SEGMENT, data)
}

func parseSegmentCmsgSize(t *testing.T, oob []byte) int {
	t.Helper()
	for len(oob) > 0 {
		hdr, data, rem, err := unix.ParseOneSocketControlMessage(oob)
		require.NoError(t, err)
		if int(hdr.Level) == unix.IPPROTO_UDP && int(hdr.Type) == unix.UDP_SEGMENT {
			require.GreaterOrEqual(t, len(data), 2)
			return int(binary.NativeEndian.Uint16(data))
		}
		if len(rem) == 0 {
			break
		}
		oob = rem
	}
	t.Fatalf("no UDP_SEGMENT cmsg found in %x", oob)
	return 0
}

func TestSplitGSOOOB(t *testing.T) {
	seg, patched, stripped, ok := splitGSOOOB(nil)
	require.False(t, ok)
	require.Zero(t, seg)
	require.Nil(t, patched)
	require.Nil(t, stripped)

	other := makeCmsg(unix.IPPROTO_IP, unix.IP_TOS, []byte{0x20})
	seg, patched, stripped, ok = splitGSOOOB(other)
	require.False(t, ok)
	require.Zero(t, seg)
	require.Equal(t, other, patched)
	require.Equal(t, other, stripped)

	gso := makeSegmentOOB(1200)
	ecn := makeCmsg(unix.IPPROTO_IP, unix.IP_TOS, []byte{0x20})
	combined := append(append([]byte(nil), gso...), ecn...)

	seg, patched, stripped, ok = splitGSOOOB(combined)
	require.True(t, ok)
	require.Equal(t, 1200, seg)
	require.Len(t, patched, len(combined))
	require.Equal(t, 1200+smSaltLen, parseSegmentCmsgSize(t, patched))
	require.Equal(t, ecn, stripped, "stripped OOB must keep non-GSO cmsgs")

	// GSO cmsg after another cmsg.
	combined2 := append(append([]byte(nil), ecn...), gso...)
	seg, patched, stripped, ok = splitGSOOOB(combined2)
	require.True(t, ok)
	require.Equal(t, 1200, seg)
	require.Equal(t, 1200+smSaltLen, parseSegmentCmsgSize(t, patched))
	require.Equal(t, ecn, stripped)

	// Malformed input must not panic and must report no GSO.
	seg, _, _, ok = splitGSOOOB([]byte{1, 2, 3})
	require.False(t, ok)
	require.Zero(t, seg)
}

func TestObfsUDPGSOEndToEnd(t *testing.T) {
	sockA := listenLocalUDP(t)
	sockB := listenLocalUDP(t)
	a := wrapSalamanderUDP(t, sockA)
	b := wrapSalamanderUDP(t, sockB)

	p1 := bytes.Repeat([]byte{'a'}, 1200)
	p2 := bytes.Repeat([]byte{'b'}, 1200)
	p3 := bytes.Repeat([]byte{'c'}, 500)
	batch := append(append(append([]byte(nil), p1...), p2...), p3...)
	oob := makeSegmentOOB(1200)

	n, _, err := a.WriteMsgUDP(batch, oob, sockB.LocalAddr().(*net.UDPAddr))
	if err != nil {
		// Some sandboxed kernels do not support UDP_SEGMENT; skip the
		// end-to-end part but keep the rest of the test suite meaningful.
		if errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOPROTOOPT) || errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, os.ErrInvalid) {
			t.Skipf("UDP_SEGMENT not supported by this kernel/network: %v", err)
		}
		require.NoError(t, err)
	}
	require.Equal(t, len(batch), n)

	require.NoError(t, sockB.SetReadDeadline(time.Now().Add(3*time.Second)))
	want := [][]byte{p1, p2, p3}
	got := 0
	msgs := make([]ipv4.Message, 8)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, 1452)}
		msgs[i].OOB = make([]byte, 128)
	}
	for got < len(want) {
		n, err := b.ReadBatch(msgs, 0)
		require.NoError(t, err)
		require.Greater(t, n, 0)
		for i := 0; i < n && got < len(want); i++ {
			require.Equal(t, want[got], msgs[i].Buffers[0][:msgs[i].N], "segment %d mismatch", got)
			got++
		}
	}
}

func TestObfsUDPSinglePacketStripsStaleGSOCmsg(t *testing.T) {
	sockA := listenLocalUDP(t)
	sockB := listenLocalUDP(t)
	a := wrapSalamanderUDP(t, sockA)
	b := wrapSalamanderUDP(t, sockB)

	payload := bytes.Repeat([]byte{'x'}, 800)
	n, _, err := a.WriteMsgUDP(payload, makeSegmentOOB(1200), sockB.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	require.Equal(t, len(payload), n)

	require.NoError(t, sockB.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 1452)
	oob := make([]byte, 128)
	n, _, _, _, err = b.ReadMsgUDP(buf, oob)
	require.NoError(t, err)
	require.Equal(t, payload, buf[:n])
}

// recordingUDPLikeConn is a UDP-like PacketConn that does not implement
// ReadMsgUDP/WriteMsgUDP and is not a net.Conn.
type recordingUDPLikeConn struct {
	writes [][]byte
	addrs  []net.Addr
}

func (c *recordingUDPLikeConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, nil }
func (c *recordingUDPLikeConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.addrs = append(c.addrs, addr)
	return len(p), nil
}
func (c *recordingUDPLikeConn) Close() error                          { return nil }
func (c *recordingUDPLikeConn) LocalAddr() net.Addr                   { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *recordingUDPLikeConn) SetDeadline(time.Time) error           { return nil }
func (c *recordingUDPLikeConn) SetReadDeadline(time.Time) error       { return nil }
func (c *recordingUDPLikeConn) SetWriteDeadline(time.Time) error      { return nil }
func (c *recordingUDPLikeConn) SyscallConn() (syscall.RawConn, error) { return nil, nil }
func (c *recordingUDPLikeConn) SetReadBuffer(int) error               { return nil }
func (c *recordingUDPLikeConn) SetWriteBuffer(int) error              { return nil }

func TestObfsUDPGSOFallbackWithoutWriteMsgUDP(t *testing.T) {
	rec := &recordingUDPLikeConn{}
	obfs, err := newSalamanderObfuscator([]byte("fallback-psk"))
	require.NoError(t, err)
	wrapped := wrapPacketConn(rec, obfs)
	u, ok := wrapped.(*obfsPacketConnUDP)
	require.True(t, ok)
	require.Nil(t, u.msgConn)
	require.Nil(t, u.rawBatch)

	p1 := bytes.Repeat([]byte{'1'}, 1200)
	p2 := bytes.Repeat([]byte{'2'}, 500)
	batch := append(append([]byte(nil), p1...), p2...)
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	n, _, err := u.WriteMsgUDP(batch, makeSegmentOOB(1200), dst)
	require.NoError(t, err)
	require.Equal(t, len(batch), n)

	require.Len(t, rec.writes, 2, "GSO batch must fall back to two individual datagrams")
	require.Len(t, rec.writes[0], len(p1)+smSaltLen)
	require.Len(t, rec.writes[1], len(p2)+smSaltLen)
	out := make([]byte, len(batch))
	got := obfs.Deobfuscate(rec.writes[0], out)
	require.Equal(t, len(p1), got)
	require.Equal(t, p1, out[:got])
	got = obfs.Deobfuscate(rec.writes[1], out)
	require.Equal(t, len(p2), got)
	require.Equal(t, p2, out[:got])
	for _, addr := range rec.addrs {
		require.Equal(t, dst, addr)
	}
}

// recordingMsgUDPLikeConn extends recordingUDPLikeConn with WriteMsgUDP.
// It fails writes that carry OOB (a GSO attempt), and accepts single writes.
type recordingMsgUDPLikeConn struct {
	*recordingUDPLikeConn
	gsoAttempts int
	singleCalls int
}

func (c *recordingMsgUDPLikeConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	return 0, 0, 0, nil, nil
}

func (c *recordingMsgUDPLikeConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if len(oob) > 0 {
		c.gsoAttempts++
		return 0, 0, &os.SyscallError{Syscall: "write", Err: syscall.EIO}
	}
	c.singleCalls++
	c.writes = append(c.writes, append([]byte(nil), b...))
	c.addrs = append(c.addrs, addr)
	return len(b), len(oob), nil
}

func TestObfsUDPGSOWriteErrorPropagatesWithMsgConn(t *testing.T) {
	rec := &recordingMsgUDPLikeConn{recordingUDPLikeConn: &recordingUDPLikeConn{}}
	obfs, err := newSalamanderObfuscator([]byte("fallback-psk"))
	require.NoError(t, err)
	wrapped := wrapPacketConn(rec, obfs)
	u, ok := wrapped.(*obfsPacketConnUDP)
	require.True(t, ok)
	require.NotNil(t, u.msgConn)
	require.Nil(t, u.rawBatch, "not a net.Conn, so batch path is unavailable")

	p1 := bytes.Repeat([]byte{'a'}, 1200)
	p2 := bytes.Repeat([]byte{'b'}, 500)
	batch := append(append([]byte(nil), p1...), p2...)
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}

	// A GSO write must surface the underlying error unchanged so quic-go's
	// sconn.Write can detect it with IsGSOError and disable GSO.
	n, oobn, err := u.WriteMsgUDP(batch, makeSegmentOOB(1200), dst)
	require.Error(t, err)
	require.ErrorIs(t, err, syscall.EIO)
	require.Zero(t, n)
	require.Zero(t, oobn)
	require.Equal(t, 1, rec.gsoAttempts)
	require.Zero(t, rec.singleCalls)
	require.Empty(t, rec.writes)

	// Simulate quic-go's fallback after disabling GSO: resend each segment as
	// an individual datagram through the wrapper.
	out := make([]byte, len(batch))
	for i, want := range [][]byte{p1, p2} {
		n, oobn, err = u.WriteMsgUDP(want, nil, dst)
		require.NoError(t, err)
		require.Equal(t, len(want), n)
		require.Zero(t, oobn)
		require.Equal(t, i+1, rec.singleCalls)
		got := obfs.Deobfuscate(rec.writes[i], out)
		require.Equal(t, want, out[:got])
	}
	require.Len(t, rec.writes, 2)
}
