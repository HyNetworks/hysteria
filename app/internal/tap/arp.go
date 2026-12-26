package tap

import (
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/header/parse"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// The gVisor fork's built-in ARP implementation is not usable with the gateway
// stack for two reasons:
//
//  1. It answers ARP requests for any target address when the NIC is in
//     spoofing mode, because spoofing makes CheckLocalAddress return true for
//     every address. That makes the gateway claim every IP on the segment,
//     causing clients' DHCP duplicate-address detection to see a conflict.
//  2. Its LinkAddressRequest uses the route's local (spoofed) source IP as the
//     ARP sender protocol address. Replies to forwarded WAN traffic therefore
//     emit ARP requests with a WAN source address, leaking it to the segment.
//
// gatewayARPProtocol replaces it with a small ARP implementation that only
// answers for the configured gateway IPv4 address and always uses the gateway
// IPv4 address as the sender protocol address in outgoing ARP requests.

type gatewayARPProtocol struct {
	stack   *stack.Stack
	gateway tcpip.Address
}

func newGatewayARPProtocol(gateway netip.Addr) stack.NetworkProtocolFactory {
	gatewayAddr := toTCPIPAddress(gateway)
	return func(s *stack.Stack) stack.NetworkProtocol {
		return &gatewayARPProtocol{
			stack:   s,
			gateway: gatewayAddr,
		}
	}
}

func (p *gatewayARPProtocol) Number() tcpip.NetworkProtocolNumber {
	return header.ARPProtocolNumber
}

func (p *gatewayARPProtocol) MinimumPacketSize() int {
	return header.ARPSize
}

func (*gatewayARPProtocol) ParseAddresses([]byte) (src, dst tcpip.Address) {
	return tcpip.Address{}, tcpip.Address{}
}

func (p *gatewayARPProtocol) NewEndpoint(nic stack.NetworkInterface, _ stack.TransportDispatcher) stack.NetworkEndpoint {
	return &gatewayARPEndpoint{
		protocol: p,
		nic:      nic,
	}
}

func (*gatewayARPProtocol) SetOption(tcpip.SettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}

func (*gatewayARPProtocol) Option(tcpip.GettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}

func (*gatewayARPProtocol) Close() {}

func (*gatewayARPProtocol) Wait() {}

func (*gatewayARPProtocol) Parse(pkt *stack.PacketBuffer) (tcpip.TransportProtocolNumber, bool, bool) {
	return 0, false, parse.ARP(pkt)
}

type gatewayARPEndpoint struct {
	protocol *gatewayARPProtocol
	nic      stack.NetworkInterface
	enabled  atomic.Bool
}

var (
	_ stack.NetworkEndpoint          = (*gatewayARPEndpoint)(nil)
	_ stack.LinkAddressResolver      = (*gatewayARPEndpoint)(nil)
	_ stack.DuplicateAddressDetector = (*gatewayARPEndpoint)(nil)
)

// CheckDuplicateAddress implements stack.DuplicateAddressDetector. Duplicate
// address detection is not needed for the gateway's statically configured
// address.
func (*gatewayARPEndpoint) CheckDuplicateAddress(tcpip.Address, stack.DADCompletionHandler) stack.DADCheckAddressDisposition {
	return stack.DADDisabled
}

func (*gatewayARPEndpoint) SetDADConfigurations(stack.DADConfigurations) {}

func (*gatewayARPEndpoint) DuplicateAddressProtocol() tcpip.NetworkProtocolNumber {
	return header.IPv4ProtocolNumber
}

func (e *gatewayARPEndpoint) Enable() tcpip.Error {
	if !e.nic.Enabled() {
		return &tcpip.ErrNotPermitted{}
	}
	e.enabled.Store(true)
	return nil
}

func (e *gatewayARPEndpoint) Enabled() bool {
	return e.nic.Enabled() && e.enabled.Load()
}

func (e *gatewayARPEndpoint) Disable() {
	e.enabled.Store(false)
}

func (*gatewayARPEndpoint) DefaultTTL() uint8 {
	return 0
}

func (e *gatewayARPEndpoint) MTU() uint32 {
	return e.nic.MTU() - uint32(e.MaxHeaderLength())
}

func (*gatewayARPEndpoint) EndpointHeaderSize() uint32 {
	return header.ARPSize
}

func (e *gatewayARPEndpoint) MaxHeaderLength() uint16 {
	return e.nic.MaxHeaderLength() + header.ARPSize
}

func (*gatewayARPEndpoint) Close() {}

func (*gatewayARPEndpoint) WritePacket(*stack.Route, stack.NetworkHeaderParams, *stack.PacketBuffer) tcpip.Error {
	return &tcpip.ErrNotSupported{}
}

func (*gatewayARPEndpoint) WriteHeaderIncludedPacket(*stack.Route, *stack.PacketBuffer) tcpip.Error {
	return &tcpip.ErrNotSupported{}
}

func (*gatewayARPEndpoint) NetworkProtocolNumber() tcpip.NetworkProtocolNumber {
	return header.ARPProtocolNumber
}

func (*gatewayARPEndpoint) Stats() stack.NetworkEndpointStats {
	return &gatewayARPStats{}
}

func (e *gatewayARPEndpoint) HandlePacket(pkt *stack.PacketBuffer) {
	if !e.Enabled() {
		return
	}
	if _, _, ok := e.protocol.Parse(pkt); !ok {
		return
	}
	h := header.ARP(pkt.NetworkHeader().Slice())
	if !h.IsValid() {
		return
	}

	switch h.Op() {
	case header.ARPRequest:
		// Only answer requests targeting the gateway itself. In particular, do
		// not use e.nic.CheckLocalAddress here: spoofing mode makes it return
		// true for every address.
		targetAddr := tcpip.AddrFrom4Slice(h.ProtocolAddressTarget())
		if targetAddr != e.protocol.gateway {
			return
		}

		remoteAddr := tcpip.AddrFrom4Slice(h.ProtocolAddressSender())
		remoteLinkAddr := tcpip.LinkAddress(h.HardwareAddressSender())
		// ARP probes use an unspecified sender address; do not create a
		// neighbor entry for 0.0.0.0.
		if !remoteAddr.Unspecified() {
			if err := e.nic.HandleNeighborProbe(header.IPv4ProtocolNumber, remoteAddr, remoteLinkAddr); err != nil {
				if _, ok := err.(*tcpip.ErrNotSupported); !ok {
					panic(fmt.Sprintf("unexpected error when informing NIC of neighbor probe message: %s", err))
				}
			}
		}

		respPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: int(e.nic.MaxHeaderLength()) + header.ARPSize,
		})
		defer respPkt.DecRef()
		packet := header.ARP(respPkt.NetworkHeader().Push(header.ARPSize))
		respPkt.NetworkProtocolNumber = header.ARPProtocolNumber
		packet.SetIPv4OverEthernet()
		packet.SetOp(header.ARPReply)
		_ = copy(packet.HardwareAddressSender(), e.nic.LinkAddress())
		copy(packet.ProtocolAddressSender(), e.protocol.gateway.AsSlice())
		origSender := h.HardwareAddressSender()
		copy(packet.HardwareAddressTarget(), origSender)
		copy(packet.ProtocolAddressTarget(), h.ProtocolAddressSender())

		if err := e.nic.WritePacketToRemote(tcpip.LinkAddress(origSender), respPkt); err != nil {
			return
		}

	case header.ARPReply:
		addr := tcpip.AddrFrom4Slice(h.ProtocolAddressSender())
		linkAddr := tcpip.LinkAddress(h.HardwareAddressSender())
		err := e.nic.HandleNeighborConfirmation(header.IPv4ProtocolNumber, addr, linkAddr, stack.ReachabilityConfirmationFlags{
			// Only unicast ARP replies are considered solicited. Broadcast
			// replies are gratuitous ARP replies and should not move neighbor
			// entries to the reachable state.
			Solicited: pkt.PktType == tcpip.PacketHost,
			Override:  false,
			IsRouter:  false,
		})
		if err != nil {
			if _, ok := err.(*tcpip.ErrNotSupported); !ok {
				panic(fmt.Sprintf("unexpected error when informing NIC of neighbor confirmation message: %s", err))
			}
		}
	}
}

// LinkAddressProtocol implements stack.LinkAddressResolver.LinkAddressProtocol.
func (*gatewayARPEndpoint) LinkAddressProtocol() tcpip.NetworkProtocolNumber {
	return header.IPv4ProtocolNumber
}

// LinkAddressRequest implements stack.LinkAddressResolver.LinkAddressRequest.
// The sender protocol address is always the gateway IPv4 address, even when
// resolving a neighbor for a packet whose spoofed source is a remote WAN
// address.
func (e *gatewayARPEndpoint) LinkAddressRequest(targetAddr, _ tcpip.Address, remoteLinkAddr tcpip.LinkAddress) tcpip.Error {
	if len(remoteLinkAddr) == 0 {
		remoteLinkAddr = header.EthernetBroadcastAddress
	}
	return e.sendARPRequest(e.protocol.gateway, targetAddr, remoteLinkAddr)
}

func (e *gatewayARPEndpoint) sendARPRequest(localAddr, targetAddr tcpip.Address, remoteLinkAddr tcpip.LinkAddress) tcpip.Error {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: int(e.MaxHeaderLength()),
	})
	defer pkt.DecRef()
	h := header.ARP(pkt.NetworkHeader().Push(header.ARPSize))
	pkt.NetworkProtocolNumber = header.ARPProtocolNumber
	h.SetIPv4OverEthernet()
	h.SetOp(header.ARPRequest)
	copy(h.HardwareAddressSender(), e.nic.LinkAddress())
	copy(h.ProtocolAddressSender(), localAddr.AsSlice())
	copy(h.ProtocolAddressTarget(), targetAddr.AsSlice())
	return e.nic.WritePacketToRemote(remoteLinkAddr, pkt)
}

// ResolveStaticAddress implements stack.LinkAddressResolver.ResolveStaticAddress.
func (*gatewayARPEndpoint) ResolveStaticAddress(addr tcpip.Address) (tcpip.LinkAddress, bool) {
	if addr == header.IPv4Broadcast {
		return header.EthernetBroadcastAddress, true
	}
	if header.IsV4MulticastAddress(addr) {
		return header.EthernetAddressFromMulticastIPv4Address(addr), true
	}
	return "", false
}

type gatewayARPStats struct{}

func (*gatewayARPStats) IsNetworkEndpointStats() {}
