package tap

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/app/v2/internal/forwarding"
)

func (s *Server) startGatewayForwarders() error {
	for i, entry := range s.TCPForwarding {
		if err := validateForwardListen(entry.Listen, s.GatewayIPv4, "TCP", i); err != nil {
			return err
		}
		if entry.Remote == "" {
			return fmt.Errorf("TAP TCP forwarding[%d]: remote address is empty", i)
		}
		listener, err := gonet.ListenTCP(s.netStack, tcpip.FullAddress{
			NIC:  nicID,
			Addr: toTCPIPAddress(entry.Listen.Addr()),
			Port: entry.Listen.Port(),
		}, ipv4.ProtocolNumber)
		if err != nil {
			return fmt.Errorf("listen TCP %s: %w", entry.Listen, err)
		}
		s.closers = append(s.closers, listener)
		tunnel := &forwarding.TCPTunnel{
			HyClient:    s.HyClient,
			Remote:      entry.Remote,
			EventLogger: &tapTCPForwardLogger{logger: s.logger()},
		}
		s.flowWG.Add(1)
		go func() {
			defer s.flowWG.Done()
			if err := tunnel.Serve(listener); err != nil && s.ctx.Err() == nil {
				s.logger().Debug("TAP TCP forwarder stopped",
					zap.String("listen", entry.Listen.String()),
					zap.String("remote", entry.Remote),
					zap.Error(err))
			}
		}()
	}

	for i, entry := range s.UDPForwarding {
		if err := validateForwardListen(entry.Listen, s.GatewayIPv4, "UDP", i); err != nil {
			return err
		}
		if entry.Remote == "" {
			return fmt.Errorf("TAP UDP forwarding[%d]: remote address is empty", i)
		}
		if entry.Timeout < 0 {
			return fmt.Errorf("TAP UDP forwarding[%d]: timeout must not be negative", i)
		}
		timeout := entry.Timeout
		if timeout == 0 {
			timeout = DefaultUDPForwardTimeout
		}
		local := tcpip.FullAddress{
			NIC:  nicID,
			Addr: toTCPIPAddress(entry.Listen.Addr()),
			Port: entry.Listen.Port(),
		}
		pc, err := gonet.DialUDP(s.netStack, &local, nil, ipv4.ProtocolNumber)
		if err != nil {
			return fmt.Errorf("listen UDP %s: %w", entry.Listen, err)
		}
		s.closers = append(s.closers, pc)
		tunnel := &forwarding.UDPTunnel{
			HyClient:    s.HyClient,
			Remote:      entry.Remote,
			Timeout:     timeout,
			EventLogger: &tapUDPForwardLogger{logger: s.logger()},
		}
		s.flowWG.Add(1)
		go func() {
			defer s.flowWG.Done()
			if err := tunnel.Serve(pc); err != nil && s.ctx.Err() == nil {
				s.logger().Debug("TAP UDP forwarder stopped",
					zap.String("listen", entry.Listen.String()),
					zap.String("remote", entry.Remote),
					zap.Error(err))
			}
		}()
	}
	return nil
}

func validateForwardListen(listen netip.AddrPort, gateway netip.Addr, protocol string, index int) error {
	if !listen.IsValid() {
		return fmt.Errorf("TAP %s forwarding[%d]: invalid listen address", protocol, index)
	}
	if !listen.Addr().Is4() {
		return fmt.Errorf("TAP %s forwarding[%d]: listen address must be IPv4", protocol, index)
	}
	if listen.Addr().Unmap() != gateway {
		return fmt.Errorf("TAP %s forwarding[%d]: listen address must be gateway IPv4 %s", protocol, index, gateway)
	}
	if listen.Port() == 0 {
		return fmt.Errorf("TAP %s forwarding[%d]: port must be between 1 and 65535", protocol, index)
	}
	return nil
}

type tapTCPForwardLogger struct {
	logger *zap.Logger
}

func (l *tapTCPForwardLogger) Connect(addr net.Addr) {
	l.logger.Debug("TAP TCP forwarding connect", zap.String("client", addrString(addr)))
}

func (l *tapTCPForwardLogger) Error(addr net.Addr, err error) {
	if err == nil {
		l.logger.Debug("TAP TCP forwarding closed", zap.String("client", addrString(addr)))
	} else {
		l.logger.Warn("TAP TCP forwarding error", zap.String("client", addrString(addr)), zap.Error(err))
	}
}

type tapUDPForwardLogger struct {
	logger *zap.Logger
}

func (l *tapUDPForwardLogger) Connect(addr net.Addr) {
	l.logger.Debug("TAP UDP forwarding connect", zap.String("client", addrString(addr)))
}

func (l *tapUDPForwardLogger) Error(addr net.Addr, err error) {
	if err == nil {
		l.logger.Debug("TAP UDP forwarding closed", zap.String("client", addrString(addr)))
	} else {
		l.logger.Warn("TAP UDP forwarding error", zap.String("client", addrString(addr)), zap.Error(err))
	}
}

func addrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}
