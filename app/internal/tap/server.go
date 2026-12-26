package tap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
)

const (
	DefaultMTU uint32 = 1500
	MinMTU     uint32 = 576
	MaxMTU     uint32 = 65535

	// MaxInterfaceNameLength is IFNAMSIZ - 1 on Linux.
	MaxInterfaceNameLength = 15

	DefaultTimeout = 5 * time.Minute

	// DefaultUDPForwardTimeout is the default idle timeout for configured
	// gateway UDP forwarding listeners.
	DefaultUDPForwardTimeout = 60 * time.Second

	// DefaultMaxUDPSessions is the default maximum number of concurrent
	// catch-all UDP sessions.
	DefaultMaxUDPSessions = 1024

	maxTCPInFlight = 1024
)

// DefaultGatewayMAC is a deterministic locally administered MAC address for
// the userspace TAP gateway.
var DefaultGatewayMAC = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}

// EventLogger mirrors the event logger used by the TUN server.
type EventLogger interface {
	TCPRequest(addr, reqAddr string)
	TCPError(addr, reqAddr string, err error)
	UDPRequest(addr string)
	UDPError(addr string, err error)
}

// TCPForwardingEntry is a gateway-bound TCP listener forwarding to a fixed
// remote host:port through Hysteria.
type TCPForwardingEntry struct {
	Listen netip.AddrPort
	Remote string
}

// UDPForwardingEntry is a gateway-bound UDP listener forwarding each client
// flow to a fixed remote host:port through Hysteria.
type UDPForwardingEntry struct {
	Listen  netip.AddrPort
	Remote  string
	Timeout time.Duration
}

// Server implements the userspace IPv4 NAT gateway behind a Linux TAP device.
type Server struct {
	HyClient    client.Client
	EventLogger EventLogger

	// Logger is optional; a no-op logger is used when nil.
	Logger *zap.Logger

	IfName string
	MTU    uint32
	// Timeout is the idle timeout for catch-all UDP flows.
	Timeout time.Duration
	// MaxUDPSessions is the maximum number of concurrent catch-all UDP
	// sessions. Zero uses DefaultMaxUDPSessions.
	MaxUDPSessions int

	GatewayIPv4  netip.Addr
	PrefixLength int
	// GatewayMAC is optional; when all zero it defaults to DefaultGatewayMAC.
	GatewayMAC [6]byte

	// TCPForwarding and UDPForwarding expose listeners bound to GatewayIPv4
	// that forward to fixed remote destinations through HyClient.
	TCPForwarding []TCPForwardingEntry
	UDPForwarding []UDPForwardingEntry

	// linkFactory is overridden in tests to inject a non-TAP link endpoint.
	linkFactory func(name string, mtu uint32, mac net.HardwareAddr) (stack.LinkEndpoint, io.Closer, error)

	mu      sync.Mutex
	closed  bool
	done    chan struct{}
	ready   chan struct{}
	closers []io.Closer // closed in reverse order

	ctx        context.Context
	cancel     context.CancelFunc
	netStack   *stack.Stack
	subnet     netip.Prefix
	broadcast  netip.Addr
	udpLimiter *udpSessionLimiter

	flowMu      sync.Mutex
	flowsClosed bool
	udpFlows    map[stack.TransportEndpointID]*udpFlow
	flowWG      sync.WaitGroup
}

// Serve sets up the TAP interface and gVisor stack, then forwards traffic
// until Close is called.
func (s *Server) Serve() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.done = make(chan struct{})
	s.ready = make(chan struct{})
	if err := s.start(); err != nil {
		_ = s.closeLocked()
		close(s.ready)
		s.mu.Unlock()
		return err
	}
	done := s.done
	close(s.ready)
	s.mu.Unlock()
	<-done
	return nil
}

// Close tears down the stack and TAP interface and aborts active flows.
// It is safe to call Close multiple times.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	return s.closeLocked()
}

func (s *Server) closeLocked() error {
	s.closed = true
	s.flowMu.Lock()
	s.flowsClosed = true
	s.flowMu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}

	var errs []error
	for _, c := range slices.Backward(s.closers) {
		if c != nil {
			errs = append(errs, c.Close())
		}
	}
	s.closers = nil
	s.flowWG.Wait()
	if s.done != nil {
		close(s.done)
		s.done = nil
	}
	return errors.Join(errs...)
}

func (s *Server) start() error {
	if s.HyClient == nil {
		return errors.New("TAP gateway requires a Hysteria client")
	}
	if s.IfName == "" {
		return errors.New("TAP interface name is empty")
	}
	if len(s.IfName) > MaxInterfaceNameLength {
		return fmt.Errorf("TAP interface name %q is too long (max %d bytes)", s.IfName, MaxInterfaceNameLength)
	}
	if s.MTU == 0 {
		s.MTU = DefaultMTU
	}
	if s.MTU < MinMTU || s.MTU > MaxMTU {
		return fmt.Errorf("TAP MTU %d is out of range (%d..%d)", s.MTU, MinMTU, MaxMTU)
	}
	if s.Timeout < 0 {
		return errors.New("TAP UDP timeout must not be negative")
	}
	if s.Timeout == 0 {
		s.Timeout = DefaultTimeout
	}
	if s.MaxUDPSessions < 0 {
		return errors.New("TAP max UDP sessions must not be negative")
	}
	if s.MaxUDPSessions == 0 {
		s.MaxUDPSessions = DefaultMaxUDPSessions
	}

	subnet, broadcast, err := normalizeGateway(s.GatewayIPv4, s.PrefixLength)
	if err != nil {
		return err
	}
	s.subnet = subnet
	s.broadcast = broadcast

	mac := s.GatewayMAC
	if mac == ([6]byte{}) {
		mac = DefaultGatewayMAC
		s.GatewayMAC = mac
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	s.cancel = cancel
	s.udpFlows = make(map[stack.TransportEndpointID]*udpFlow)
	s.udpLimiter = newUDPSessionLimiter(s.MaxUDPSessions)

	factory := s.linkFactory
	if factory == nil {
		factory = createLinkEndpoint
	}
	linkEP, linkCloser, err := factory(s.IfName, s.MTU, net.HardwareAddr(mac[:]))
	if err != nil {
		return fmt.Errorf("failed to create TAP interface: %w", err)
	}
	if linkCloser != nil {
		s.closers = append(s.closers, linkCloser)
	}

	st := newStack(s.GatewayIPv4)
	s.netStack = st
	s.closers = append(s.closers, closerFunc(func() error {
		st.Destroy()
		return nil
	}))
	if err := s.configureStack(st, linkEP); err != nil {
		return err
	}
	if err := s.startGatewayForwarders(); err != nil {
		return err
	}
	return nil
}

func normalizeGateway(gateway netip.Addr, prefixLen int) (netip.Prefix, netip.Addr, error) {
	if !gateway.IsValid() {
		return netip.Prefix{}, netip.Addr{}, errors.New("gateway IPv4 is required")
	}
	if !gateway.Is4() {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("gateway address %s is not an IPv4 address", gateway)
	}
	gateway = gateway.Unmap()
	if gateway.IsUnspecified() || gateway.IsMulticast() || gateway == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("gateway address %s is not a unicast IPv4 address", gateway)
	}
	if prefixLen < 1 || prefixLen > 30 {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("prefix length %d is out of range (1..30)", prefixLen)
	}
	prefix := netip.PrefixFrom(gateway, prefixLen).Masked()
	broadcast := BroadcastIPv4(prefix)
	if gateway == prefix.Addr() {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("gateway address %s is the subnet network address", gateway)
	}
	if gateway == broadcast {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("gateway address %s is the subnet broadcast address", gateway)
	}
	return prefix, broadcast, nil
}

// BroadcastIPv4 returns the directed broadcast address of an IPv4 prefix.
func BroadcastIPv4(prefix netip.Prefix) netip.Addr {
	addr := prefix.Masked().Addr().Unmap().As4()
	ones := prefix.Bits()
	for i := range 4 {
		bit := i * 8
		switch {
		case ones <= bit:
			addr[i] = 0xff
		case ones < bit+8:
			hostBits := bit + 8 - ones
			addr[i] |= byte((uint16(1) << hostBits) - 1)
		}
	}
	return netip.AddrFrom4(addr)
}

func (s *Server) logger() *zap.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return zap.NewNop()
}

type closerFunc func() error

func (f closerFunc) Close() error {
	return f()
}

type udpSessionLimiter struct {
	mu     sync.Mutex
	limit  int
	active int
}

func newUDPSessionLimiter(limit int) *udpSessionLimiter {
	return &udpSessionLimiter{limit: limit}
}

func (l *udpSessionLimiter) TryAcquire() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active >= l.limit {
		return false
	}
	l.active++
	return true
}

func (l *udpSessionLimiter) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active > 0 {
		l.active--
	}
}
