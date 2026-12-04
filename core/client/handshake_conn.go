package client

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/apernet/quic-go"
)

// handshakeSendErrorTracker records local EMSGSIZE/WSAEMSGSIZE send errors
// observed before the QUIC/HTTP3 handshake completes, so they are not hidden
// behind generic timeouts or transport internal errors.
type handshakeSendErrorTracker struct {
	done   atomic.Bool
	hasErr atomic.Bool

	mu          sync.Mutex
	lastErr     error
	lastPayload int
}

func (t *handshakeSendErrorTracker) onWrite(payloadLen int, err error) {
	if t.done.Load() {
		return
	}
	if err == nil {
		// Once a QUIC-Initial-sized datagram succeeds on the socket, any prior
		// EMSGSIZE (for example before quic-go fell back from 1280 to 1200)
		// has been recovered from and must not taint later unrelated errors.
		if payloadLen >= minInitialPacketSize && t.hasErr.Load() {
			t.mu.Lock()
			t.lastErr = nil
			t.lastPayload = 0
			t.hasErr.Store(false)
			t.mu.Unlock()
		}
		return
	}
	if !isSendMsgSizeErr(err) {
		return
	}
	t.mu.Lock()
	t.lastErr = err
	t.lastPayload = payloadLen
	t.hasErr.Store(true)
	t.mu.Unlock()
}

func (t *handshakeSendErrorTracker) finish() {
	t.done.Store(true)
}

func (t *handshakeSendErrorTracker) wrapConnectError(err error) error {
	t.mu.Lock()
	lastErr := t.lastErr
	lastPayload := t.lastPayload
	t.mu.Unlock()
	if lastErr == nil {
		return err
	}
	if errors.Is(err, lastErr) {
		return fmt.Errorf("failed to send QUIC Initial (QUIC payload %d bytes exceeds local/path MTU): %w", lastPayload, err)
	}
	return fmt.Errorf("failed to send QUIC Initial (QUIC payload %d bytes exceeds local/path MTU): %w (%w)", lastPayload, lastErr, err)
}

type udpLikePacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type writeBufferSetter interface {
	SetWriteBuffer(int) error
}

type handshakePacketConn struct {
	net.PacketConn
	tracker *handshakeSendErrorTracker
}

func (c *handshakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	c.tracker.onWrite(len(p), err)
	return n, err
}

type handshakeUDPLikePacketConn struct {
	*handshakePacketConn
	udpConn udpLikePacketConn
}

func (c *handshakeUDPLikePacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.udpConn.SyscallConn()
}

func (c *handshakeUDPLikePacketConn) SetReadBuffer(bytes int) error {
	return c.udpConn.SetReadBuffer(bytes)
}

func (c *handshakeUDPLikePacketConn) SetWriteBuffer(bytes int) error {
	return c.udpConn.SetWriteBuffer(bytes)
}

type handshakeOOBPacketConn struct {
	*handshakePacketConn
	oobConn quic.OOBCapablePacketConn
}

func (c *handshakeOOBPacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.oobConn.SyscallConn()
}

func (c *handshakeOOBPacketConn) SetReadBuffer(bytes int) error {
	return c.oobConn.SetReadBuffer(bytes)
}

func (c *handshakeOOBPacketConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	return c.oobConn.ReadMsgUDP(b, oob)
}

func (c *handshakeOOBPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	n, oobn, err := c.oobConn.WriteMsgUDP(b, oob, addr)
	c.tracker.onWrite(len(b), err)
	return n, oobn, err
}

type handshakeOOBWriteBufPacketConn struct {
	*handshakeOOBPacketConn
	wb writeBufferSetter
}

func (c *handshakeOOBWriteBufPacketConn) SetWriteBuffer(bytes int) error {
	return c.wb.SetWriteBuffer(bytes)
}

func wrapHandshakePacketConn(conn net.PacketConn) (net.PacketConn, *handshakeSendErrorTracker) {
	tracker := &handshakeSendErrorTracker{}
	base := &handshakePacketConn{
		PacketConn: conn,
		tracker:    tracker,
	}
	if oobConn, ok := conn.(quic.OOBCapablePacketConn); ok {
		oobWrapper := &handshakeOOBPacketConn{
			handshakePacketConn: base,
			oobConn:             oobConn,
		}
		if wb, ok := conn.(writeBufferSetter); ok {
			return &handshakeOOBWriteBufPacketConn{
				handshakeOOBPacketConn: oobWrapper,
				wb:                     wb,
			}, tracker
		}
		return oobWrapper, tracker
	}
	if udpConn, ok := conn.(udpLikePacketConn); ok {
		return &handshakeUDPLikePacketConn{
			handshakePacketConn: base,
			udpConn:             udpConn,
		}, tracker
	}
	return base, tracker
}
