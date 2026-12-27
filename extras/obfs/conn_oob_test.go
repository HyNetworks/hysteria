package obfs

import (
	"bytes"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
)

func listenLocalUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func wrapSalamanderUDP(t *testing.T, conn *net.UDPConn) *obfsPacketConnUDP {
	t.Helper()
	wrapped, err := WrapPacketConnSalamander(conn, []byte("bench-password"))
	require.NoError(t, err)
	u, ok := wrapped.(*obfsPacketConnUDP)
	require.True(t, ok, "UDP socket should use obfsPacketConnUDP")
	return u
}

func TestObfsUDPFastPathWiring(t *testing.T) {
	a := wrapSalamanderUDP(t, listenLocalUDP(t))
	require.NotNil(t, a.msgConn, "msgConn should be populated for *net.UDPConn")
	require.NotNil(t, a.rawBatch, "rawBatch should be populated for *net.UDPConn")

	// Verify all interfaces quic-go needs for its OOB/GSO/batch fast path.
	var pc net.PacketConn = a
	_, ok := pc.(interface {
		ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
		WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
		SyscallConn() (syscall.RawConn, error)
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	})
	require.True(t, ok)
}

func TestObfsUDPWriteMsgUDPReadMsgUDP(t *testing.T) {
	sockA := listenLocalUDP(t)
	sockB := listenLocalUDP(t)
	a := wrapSalamanderUDP(t, sockA)
	b := wrapSalamanderUDP(t, sockB)

	for _, size := range []int{1, 17, 1200, 1452} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		n, _, err := a.WriteMsgUDP(payload, nil, sockB.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
		require.Equal(t, size, n)

		require.NoError(t, sockB.SetReadDeadline(time.Now().Add(2*time.Second)))
		buf := make([]byte, 4096)
		oob := make([]byte, 128)
		n, oobn, _, addr, err := b.ReadMsgUDP(buf, oob)
		require.NoError(t, err)
		require.Equal(t, size, n)
		require.Equal(t, 0, oobn)
		require.Equal(t, payload, buf[:n])
		require.NotNil(t, addr)
		require.Equal(t, sockA.LocalAddr().(*net.UDPAddr).IP.String(), addr.IP.String())
	}
}

func TestObfsUDPReadBatchAndInvalidPackets(t *testing.T) {
	sockA := listenLocalUDP(t)
	sockB := listenLocalUDP(t)
	a := wrapSalamanderUDP(t, sockA)
	b := wrapSalamanderUDP(t, sockB)

	// Send a couple of malformed packets from a raw socket; batch reading
	// must skip them without returning an error.
	raw, err := net.DialUDP("udp4", nil, sockB.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	_, _ = raw.Write([]byte{1, 2, 3})
	_, _ = raw.Write([]byte{4, 5, 6, 7, 8, 9, 10})
	require.NoError(t, raw.Close())

	sizes := []int{1, 100, 1200, 1452, 777}
	payloads := make(map[int][]byte, len(sizes))
	for i, size := range sizes {
		payload := bytes.Repeat([]byte{byte('A' + i)}, size)
		payloads[size] = payload
		n, _, err := a.WriteMsgUDP(payload, nil, sockB.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
		require.Equal(t, len(payload), n)
	}

	require.NoError(t, sockB.SetReadDeadline(time.Now().Add(3*time.Second)))
	received := make(map[int]bool, len(sizes))
	msgs := make([]ipv4.Message, 8)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, 1452)}
		msgs[i].OOB = make([]byte, 128)
	}
	for len(received) < len(sizes) {
		n, err := b.ReadBatch(msgs, 0)
		require.NoError(t, err)
		require.Greater(t, n, 0)
		for i := 0; i < n; i++ {
			msg := msgs[i]
			require.NotNil(t, msg.Addr)
			got := msg.Buffers[0][:msg.N]
			want, ok := payloads[len(got)]
			require.True(t, ok, "unexpected payload length %d", len(got))
			require.Equal(t, want, got)
			received[len(got)] = true
		}
	}
	require.Len(t, received, len(sizes))
}

func TestObfsUDPReadBatchFallbackWithoutNetConn(t *testing.T) {
	// A UDP-like wrapper that is not a net.Conn must take the single-packet
	// fallback inside ReadBatch and still deobfuscate correctly.
	sockB := listenLocalUDP(t)
	u := wrapSalamanderUDP(t, sockB)
	fallback := &obfsPacketConnUDP{
		obfsPacketConn: u.obfsPacketConn,
		UDPConn:        u.UDPConn,
		// rawBatch and msgConn intentionally nil.
	}
	sender := listenLocalUDP(t)
	senderWrapped := wrapSalamanderUDP(t, sender)
	payload := []byte("fallback-path-payload")
	_, _, err := senderWrapped.WriteMsgUDP(payload, nil, sockB.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	require.NoError(t, sockB.SetReadDeadline(time.Now().Add(2*time.Second)))

	msgs := []ipv4.Message{{
		Buffers: [][]byte{make([]byte, 1452)},
		OOB:     make([]byte, 128),
	}}
	n, err := fallback.ReadBatch(msgs, 0)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, payload, msgs[0].Buffers[0][:msgs[0].N])
	require.NotNil(t, msgs[0].Addr)
}
