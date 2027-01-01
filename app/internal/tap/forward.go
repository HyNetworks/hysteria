package tap

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
)

const (
	udpReadBufferSize = 4096

	// Hysteria's serialized UDP message has an 8-byte fixed header plus the
	// address length and address bytes. A payload of this size cannot fit in
	// the protocol's 4096-byte message buffer, even without the address, so
	// such datagrams are dropped here. Smaller payloads that still exceed the
	// exact serialized size after adding the address header are passed to
	// HyClient, whose protocol routines silently drop any message that does not
	// fit their 4096-byte buffer, keeping this check simple.
	maxUDPPayloadSize = udpReadBufferSize - 8
)

type udpFlow struct {
	conn      *gonet.UDPConn
	hyConn    client.HyUDPConn
	closeOnce sync.Once
}

func (f *udpFlow) close() {
	f.closeOnce.Do(func() {
		if f.conn != nil {
			_ = f.conn.Close()
		}
		if f.hyConn != nil {
			_ = f.hyConn.Close()
		}
	})
}

func (s *Server) forwardTarget(id stack.TransportEndpointID) (netip.Addr, string, bool) {
	ip, ok := fromTCPIPAddress(id.LocalAddress)
	if !ok || !ip.Is4() {
		return netip.Addr{}, "", false
	}
	if ip.IsUnspecified() || ip.IsMulticast() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
		ip == s.GatewayIPv4 || ip == s.subnet.Addr() || ip == s.broadcast {
		return netip.Addr{}, "", false
	}
	if id.LocalPort == 0 {
		return netip.Addr{}, "", false
	}
	return ip, net.JoinHostPort(ip.String(), strconv.Itoa(int(id.LocalPort))), true
}

func formatEndpoint(addr tcpip.Address, port uint16) string {
	ip, ok := fromTCPIPAddress(addr)
	if !ok {
		return addr.String() + ":" + strconv.Itoa(int(port))
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

func (s *Server) handleTCPForwarder(r *tcp.ForwarderRequest) {
	id := r.ID()
	_, target, ok := s.forwardTarget(id)
	if !ok {
		s.logger().Debug("TAP dropped TCP connection",
			zap.String("source", formatEndpoint(id.RemoteAddress, id.RemotePort)),
			zap.String("destination", formatEndpoint(id.LocalAddress, id.LocalPort)))
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	conn := gonet.NewTCPConn(&wq, ep)

	s.flowMu.Lock()
	if s.flowsClosed {
		s.flowMu.Unlock()
		_ = conn.Close()
		return
	}
	s.flowWG.Add(1)
	s.flowMu.Unlock()
	defer s.flowWG.Done()

	source := formatEndpoint(id.RemoteAddress, id.RemotePort)
	if s.EventLogger != nil {
		s.EventLogger.TCPRequest(source, target)
	}
	forwardErr := s.forwardTCP(s.ctx, conn, target)
	if s.EventLogger != nil {
		s.EventLogger.TCPError(source, target, forwardErr)
	}
}

func (s *Server) forwardTCP(ctx context.Context, conn net.Conn, reqAddr string) error {
	defer conn.Close()
	rc, err := s.HyClient.TCP(reqAddr)
	if err != nil {
		return err
	}
	defer rc.Close()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(rc, conn)
		errCh <- copyErr
	}()
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(conn, rc)
		errCh <- copyErr
	}()

	select {
	case err = <-errCh:
	case <-ctx.Done():
		err = nil
	}
	_ = conn.Close()
	_ = rc.Close()
	wg.Wait()
	return err
}

func (s *Server) handleUDPPacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	_, target, ok := s.forwardTarget(id)
	if !ok {
		s.logger().Debug("TAP dropped UDP packet",
			zap.String("source", formatEndpoint(id.RemoteAddress, id.RemotePort)),
			zap.String("destination", formatEndpoint(id.LocalAddress, id.LocalPort)))
		return true
	}

	s.flowMu.Lock()
	if s.flowsClosed {
		s.flowMu.Unlock()
		s.logger().Debug("TAP dropped UDP packet during shutdown")
		return true
	}
	s.flowMu.Unlock()

	if !s.acquireUDPSession() {
		s.logger().Debug("TAP dropped UDP flow: too many concurrent UDP sessions",
			zap.Int("limit", s.MaxUDPSessions))
		return true
	}

	// Use NewForwarderRequest directly instead of udp.NewForwarder: the latter
	// clones the packet in HandlePacket and never releases that clone in this
	// gVisor fork. CreateEndpoint only needs the packet during this call (it
	// clones the payload into its receive queue), so the stack-owned packet can
	// be passed directly without leaking a reference.
	req := udp.NewForwarderRequest(s.netStack, id, pkt)
	var wq waiter.Queue
	ep, err := req.CreateEndpoint(&wq)
	if err != nil {
		s.releaseUDPSession()
		s.logger().Debug("TAP failed to create UDP endpoint",
			zap.String("destination", target),
			zap.Error(gonet.TranslateNetstackError(err)))
		return false
	}
	conn := gonet.NewUDPConn(&wq, ep)
	flow := &udpFlow{conn: conn}

	s.flowMu.Lock()
	if s.flowsClosed {
		s.flowMu.Unlock()
		s.releaseUDPSession()
		_ = conn.Close()
		return true
	}
	if _, exists := s.udpFlows[id]; exists {
		s.flowMu.Unlock()
		s.releaseUDPSession()
		_ = conn.Close()
		return true
	}
	s.udpFlows[id] = flow
	s.flowWG.Add(1)
	s.flowMu.Unlock()

	source := formatEndpoint(id.RemoteAddress, id.RemotePort)
	go s.runUDPFlow(flow, target, id, source)
	return true
}

func (s *Server) acquireUDPSession() bool {
	if s.udpLimiter == nil {
		return true
	}
	return s.udpLimiter.TryAcquire()
}

func (s *Server) releaseUDPSession() {
	if s.udpLimiter != nil {
		s.udpLimiter.Release()
	}
}

func (s *Server) unregisterUDPFlow(id stack.TransportEndpointID, flow *udpFlow) {
	s.flowMu.Lock()
	if s.udpFlows[id] == flow {
		delete(s.udpFlows, id)
	}
	s.flowMu.Unlock()
}

func (s *Server) runUDPFlow(flow *udpFlow, target string, id stack.TransportEndpointID, source string) {
	defer s.flowWG.Done()
	defer s.releaseUDPSession()
	defer s.unregisterUDPFlow(id, flow)

	var wg sync.WaitGroup
	defer func() {
		flow.close()
		wg.Wait()
	}()

	if s.EventLogger != nil {
		s.EventLogger.UDPRequest(source)
	}
	hyConn, err := s.HyClient.UDP()
	if err != nil {
		if s.EventLogger != nil {
			s.EventLogger.UDPError(source, err)
		} else {
			s.logger().Warn("TAP UDP connect error",
				zap.String("destination", target), zap.Error(err))
		}
		return
	}
	flow.hyConn = hyConn

	errCh := make(chan error, 2)
	var lastActivity atomic.Int64
	touch := func() {
		lastActivity.Store(time.Now().UnixNano())
	}
	touch()

	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	wg.Add(2)
	// local (TAP client) -> remote (Hysteria)
	go func() {
		defer wg.Done()
		buffer := make([]byte, udpReadBufferSize)
		for {
			n, readErr := flow.conn.Read(buffer)
			if readErr != nil {
				errCh <- readErr
				return
			}
			if n >= maxUDPPayloadSize {
				// Too large to fit a Hysteria UDP message even before the
				// address header/varint overhead. Drop it here; packets closer
				// to the exact limit are dropped by the protocol routines when
				// serialization into their 4096-byte buffer fails.
				continue
			}
			touch()
			if sendErr := hyConn.Send(buffer[:n], target); sendErr != nil {
				errCh <- sendErr
				return
			}
		}
	}()
	// remote (Hysteria) -> local (TAP client)
	go func() {
		defer wg.Done()
		for {
			data, _, receiveErr := hyConn.Receive()
			if receiveErr != nil {
				errCh <- receiveErr
				return
			}
			touch()
			if _, writeErr := flow.conn.Write(data); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()

	var flowErr error
	timedOut := false
loop:
	for {
		select {
		case flowErr = <-errCh:
			break loop
		case <-s.ctx.Done():
			flowErr = nil
			break loop
		case <-timer.C:
			elapsed := time.Since(time.Unix(0, lastActivity.Load()))
			if elapsed >= timeout {
				timedOut = true
				flowErr = nil
				break loop
			}
			timer.Reset(timeout - elapsed)
		}
	}

	if timedOut {
		s.logger().Debug("TAP UDP flow timed out",
			zap.String("source", source), zap.String("destination", target))
	}
	if s.EventLogger != nil {
		s.EventLogger.UDPError(source, flowErr)
	} else if flowErr != nil {
		s.logger().Debug("TAP UDP flow closed",
			zap.String("source", source), zap.String("destination", target),
			zap.Error(flowErr))
	}
}
