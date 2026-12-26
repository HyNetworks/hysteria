package tap

import (
	"net/netip"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

const nicID tcpip.NICID = 1

func newStack(gateway netip.Addr) *stack.Stack {
	return stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			newGatewayARPProtocol(gateway),
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
	})
}

func (s *Server) configureStack(st *stack.Stack, linkEP stack.LinkEndpoint) error {
	sackOpt := tcpip.TCPSACKEnabled(true)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt); err != nil {
		return fmtNetstackError("enable TCP SACK", err)
	}
	moderateOpt := tcpip.TCPModerateReceiveBufferOption(true)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &moderateOpt); err != nil {
		return fmtNetstackError("enable TCP receive buffer moderation", err)
	}

	// Register catch-all forwarders before attaching the NIC so no packet can
	// reach the transport layer without a handler.
	tcpForwarder := tcp.NewForwarder(st, 0, maxTCPInFlight, s.handleTCPForwarder)
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, s.handleUDPPacket)

	if err := st.CreateNIC(nicID, linkEP); err != nil {
		return fmtNetstackError("create NIC", err)
	}
	gateway := toTCPIPAddress(s.GatewayIPv4)
	if err := st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   gateway,
			PrefixLen: s.PrefixLength,
		},
	}, stack.AddressProperties{}); err != nil {
		return fmtNetstackError("add gateway IPv4 address", err)
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
	})
	if err := st.SetPromiscuousMode(nicID, true); err != nil {
		return fmtNetstackError("enable promiscuous mode", err)
	}
	if err := st.SetSpoofing(nicID, true); err != nil {
		return fmtNetstackError("enable address spoofing", err)
	}
	return nil
}

func fmtNetstackError(action string, err tcpip.Error) error {
	return &netstackError{action: action, err: gonet.TranslateNetstackError(err)}
}

type netstackError struct {
	action string
	err    error
}

func (e *netstackError) Error() string {
	return "failed to " + e.action + ": " + e.err.Error()
}

func (e *netstackError) Unwrap() error {
	return e.err
}

func toTCPIPAddress(addr netip.Addr) tcpip.Address {
	return tcpip.AddrFrom4(addr.Unmap().As4())
}

func fromTCPIPAddress(addr tcpip.Address) (netip.Addr, bool) {
	if addr.Len() != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(addr.As4()), true
}
