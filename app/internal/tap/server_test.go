//go:build linux

// These tests use gVisor's fdbased link endpoint, which is Linux-only in the
// pinned gVisor fork.

package tap

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/checksum"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/fdbased"
	"github.com/sagernet/gvisor/pkg/tcpip/network/arp"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/apernet/hysteria/core/v2/client"
)

var (
	testGatewayIP  = netip.MustParseAddr("10.0.2.1")
	testClientIP   = netip.MustParseAddr("10.0.2.2")
	testClientMAC  = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	testGatewayMAC = DefaultGatewayMAC
)

type testHyClient struct {
	tcp func(addr string) (net.Conn, error)
	udp func() (client.HyUDPConn, error)
}

func (c *testHyClient) TCP(addr string) (net.Conn, error) {
	if c.tcp != nil {
		return c.tcp(addr)
	}
	return nil, errors.New("TCP not implemented")
}

func (c *testHyClient) UDP() (client.HyUDPConn, error) {
	if c.udp != nil {
		return c.udp()
	}
	return nil, errors.New("UDP not implemented")
}

func (c *testHyClient) Close() error { return nil }

type sentDatagram struct {
	data []byte
	addr string
}

type receivedDatagram struct {
	data []byte
	from string
}

type testHyUDPConn struct {
	sent      chan sentDatagram
	recv      chan receivedDatagram
	closed    chan struct{}
	closeOnce sync.Once
}

func newTestHyUDPConn() *testHyUDPConn {
	return &testHyUDPConn{
		sent:   make(chan sentDatagram, 16),
		recv:   make(chan receivedDatagram, 16),
		closed: make(chan struct{}),
	}
}

func (c *testHyUDPConn) Send(data []byte, addr string) error {
	select {
	case <-c.closed:
		return io.EOF
	case c.sent <- sentDatagram{data: append([]byte(nil), data...), addr: addr}:
		return nil
	}
}

func (c *testHyUDPConn) Receive() ([]byte, string, error) {
	select {
	case <-c.closed:
		return nil, "", io.EOF
	case p := <-c.recv:
		return p.data, p.from, nil
	}
}

func (c *testHyUDPConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

type eventRecord struct {
	addr, reqAddr string
	err           error
}

type testEventLogger struct {
	tcpRequest chan eventRecord
	tcpError   chan eventRecord
	udpRequest chan eventRecord
	udpError   chan eventRecord
}

func newTestEventLogger() *testEventLogger {
	return &testEventLogger{
		tcpRequest: make(chan eventRecord, 16),
		tcpError:   make(chan eventRecord, 16),
		udpRequest: make(chan eventRecord, 16),
		udpError:   make(chan eventRecord, 16),
	}
}

func (l *testEventLogger) TCPRequest(addr, reqAddr string) {
	l.tcpRequest <- eventRecord{addr: addr, reqAddr: reqAddr}
}

func (l *testEventLogger) TCPError(addr, reqAddr string, err error) {
	l.tcpError <- eventRecord{addr: addr, reqAddr: reqAddr, err: err}
}

func (l *testEventLogger) UDPRequest(addr string) {
	l.udpRequest <- eventRecord{addr: addr}
}

func (l *testEventLogger) UDPError(addr string, err error) {
	l.udpError <- eventRecord{addr: addr, err: err}
}

func receiveValue[T any](t *testing.T, ch <-chan T, timeout time.Duration) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatal("timed out waiting for value")
		var zero T
		return zero
	}
}

func startTestServer(t *testing.T, hy client.Client, timeout time.Duration, eventLogger EventLogger) (*Server, int) {
	t.Helper()
	return startTestServerWithForwarders(t, hy, timeout, eventLogger, nil, nil)
}

func startTestServerWithForwarders(t *testing.T, hy client.Client, timeout time.Duration, eventLogger EventLogger, tcp []TCPForwardingEntry, udp []UDPForwardingEntry) (*Server, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)

	server := &Server{
		HyClient:      hy,
		EventLogger:   eventLogger,
		IfName:        "hytap-test",
		MTU:           DefaultMTU,
		Timeout:       timeout,
		GatewayIPv4:   testGatewayIP,
		PrefixLength:  24,
		GatewayMAC:    testGatewayMAC,
		TCPForwarding: tcp,
		UDPForwarding: udp,
	}
	server.linkFactory = func(name string, mtu uint32, mac net.HardwareAddr) (stack.LinkEndpoint, io.Closer, error) {
		ep, err := fdbased.New(&fdbased.Options{
			FDs:                []int{fds[0]},
			MTU:                mtu,
			EthernetHeader:     true,
			Address:            tcpip.LinkAddress(string(mac)),
			PacketDispatchMode: fdbased.Readv,
		})
		if err != nil {
			return nil, nil, err
		}
		return ep, closerFunc(func() error { return unix.Close(fds[0]) }), nil
	}

	serveDone := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = server.Serve()
		close(serveDone)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		server.mu.Lock()
		ready := server.ready
		server.mu.Unlock()
		if ready != nil {
			select {
			case <-ready:
			case <-time.After(time.Until(deadline)):
				t.Fatal("timed out waiting for TAP server to start")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for TAP server to start")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-serveDone:
		if serveErr != nil {
			t.Fatalf("TAP server failed to start: %v", serveErr)
		}
	default:
	}

	t.Cleanup(func() {
		_ = server.Close()
		select {
		case <-serveDone:
		case <-time.After(5 * time.Second):
			t.Error("timed out waiting for TAP server to stop")
		}
		_ = unix.Close(fds[1])
	})
	return server, fds[1]
}

func newTestClientStack(t *testing.T, fd int, mac [6]byte, ip netip.Addr, prefixLen int) *stack.Stack {
	t.Helper()
	ep, err := fdbased.New(&fdbased.Options{
		FDs:                []int{fd},
		MTU:                DefaultMTU,
		EthernetHeader:     true,
		Address:            tcpip.LinkAddress(string(mac[:])),
		PacketDispatchMode: fdbased.Readv,
	})
	require.NoError(t, err)
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			arp.NewProtocol,
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
	})
	require.NoError(t, gonet.TranslateNetstackError(st.CreateNIC(1, ep)))
	require.NoError(t, gonet.TranslateNetstackError(st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   toTCPIPAddress(ip),
			PrefixLen: prefixLen,
		},
	}, stack.AddressProperties{})))
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	t.Cleanup(func() { st.Destroy() })
	return st
}

func addNeighbor(t *testing.T, st *stack.Stack, ip netip.Addr, mac [6]byte) {
	t.Helper()
	err := st.AddStaticNeighbor(1, ipv4.ProtocolNumber, toTCPIPAddress(ip), tcpip.LinkAddress(string(mac[:])))
	require.NoError(t, gonet.TranslateNetstackError(err))
}

func writeFrame(t *testing.T, fd int, frame []byte) {
	t.Helper()
	n, err := unix.Write(fd, frame)
	require.NoError(t, err)
	require.Equal(t, len(frame), n)
}

func readFrame(t *testing.T, fd int, timeout time.Duration) []byte {
	t.Helper()
	timeoutMs := int(timeout / time.Millisecond)
	if timeoutMs < 1 {
		timeoutMs = 1
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, timeoutMs)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		require.NoError(t, err)
		require.NotZero(t, n, "timed out waiting for Ethernet frame")
		break
	}
	buf := make([]byte, 65536)
	n, err := unix.Read(fd, buf)
	require.NoError(t, err)
	return buf[:n]
}

func buildEthernetFrame(dst, src [6]byte, etherType tcpip.NetworkProtocolNumber, payload []byte) []byte {
	frame := make([]byte, header.EthernetMinimumSize+len(payload))
	eth := header.Ethernet(frame[:header.EthernetMinimumSize])
	eth.Encode(&header.EthernetFields{
		SrcAddr: tcpip.LinkAddress(string(src[:])),
		DstAddr: tcpip.LinkAddress(string(dst[:])),
		Type:    etherType,
	})
	copy(frame[header.EthernetMinimumSize:], payload)
	return frame
}

func buildARPRequest(senderIP, targetIP netip.Addr) []byte {
	return buildARPRequestFrom(senderIP, testClientMAC, targetIP)
}

func buildARPRequestFrom(senderIP netip.Addr, senderMAC [6]byte, targetIP netip.Addr) []byte {
	body := make([]byte, header.ARPSize)
	arp := header.ARP(body)
	arp.SetIPv4OverEthernet()
	arp.SetOp(header.ARPRequest)
	copy(arp.HardwareAddressSender(), senderMAC[:])
	copy(arp.ProtocolAddressSender(), senderIP.AsSlice())
	copy(arp.ProtocolAddressTarget(), targetIP.AsSlice())
	return buildEthernetFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, senderMAC, header.ARPProtocolNumber, body)
}

func buildUDPFrame(srcIP netip.Addr, srcMAC [6]byte, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	packet := make([]byte, header.IPv4MinimumSize+udpLen)
	ip := header.IPv4(packet[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          1,
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     toTCPIPAddress(srcIP),
		DstAddr:     toTCPIPAddress(dstIP),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(packet[header.IPv4MinimumSize:])
	udp.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(udp[header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, toTCPIPAddress(srcIP), toTCPIPAddress(dstIP), uint16(udpLen))
	xsum = checksum.Checksum(udp, xsum)
	udp.SetChecksum(^xsum)
	return buildEthernetFrame(testGatewayMAC, srcMAC, header.IPv4ProtocolNumber, packet)
}

func expectNoFrame(t *testing.T, fd int, timeout time.Duration) {
	t.Helper()
	timeoutMs := int(timeout / time.Millisecond)
	if timeoutMs < 1 {
		timeoutMs = 1
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, timeoutMs)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		require.NoError(t, err)
		if n != 0 {
			buf := make([]byte, 65536)
			rn, readErr := unix.Read(fd, buf)
			require.NoError(t, readErr)
			t.Fatalf("unexpected Ethernet frame (%d bytes): %x", rn, buf[:rn])
		}
		return
	}
}

func buildICMPEchoFrame(srcIP, dstIP netip.Addr, ident, seq uint16, payload []byte) []byte {
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(payload))
	ip := header.IPv4(packet[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          1,
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     toTCPIPAddress(srcIP),
		DstAddr:     toTCPIPAddress(dstIP),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmpHdr := header.ICMPv4(packet[header.IPv4MinimumSize:])
	icmpHdr.SetType(header.ICMPv4Echo)
	icmpHdr.SetCode(0)
	icmpHdr.SetIdent(ident)
	icmpHdr.SetSequence(seq)
	copy(icmpHdr[header.ICMPv4MinimumSize:], payload)
	icmpHdr.SetChecksum(0)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr[:header.ICMPv4MinimumSize], checksum.Checksum(payload, 0)))
	return buildEthernetFrame(testGatewayMAC, testClientMAC, header.IPv4ProtocolNumber, packet)
}

func TestUDPSessionLimiter(t *testing.T) {
	limiter := newUDPSessionLimiter(2)
	require.True(t, limiter.TryAcquire())
	require.True(t, limiter.TryAcquire())
	require.False(t, limiter.TryAcquire())
	limiter.Release()
	require.True(t, limiter.TryAcquire())
	limiter.Release()
	limiter.Release()
	require.True(t, limiter.TryAcquire())
}

func TestForwardTargetGuards(t *testing.T) {
	server := &Server{GatewayIPv4: testGatewayIP, PrefixLength: 24}
	server.subnet = netip.MustParsePrefix("10.0.2.0/24")
	server.broadcast = netip.MustParseAddr("10.0.2.255")

	tests := []struct {
		name string
		ip   string
		port uint16
		ok   bool
	}{
		{name: "external", ip: "198.51.100.10", port: 80, ok: true},
		{name: "dns", ip: "1.1.1.1", port: 53, ok: true},
		{name: "gateway", ip: "10.0.2.1", port: 80, ok: false},
		{name: "subnet network", ip: "10.0.2.0", port: 80, ok: false},
		{name: "subnet broadcast", ip: "10.0.2.255", port: 80, ok: false},
		{name: "limited broadcast", ip: "255.255.255.255", port: 67, ok: false},
		{name: "multicast", ip: "224.0.0.1", port: 53, ok: false},
		{name: "unspecified", ip: "0.0.0.0", port: 67, ok: false},
		{name: "port zero", ip: "198.51.100.10", port: 0, ok: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ip := netip.MustParseAddr(test.ip)
			id := stack.TransportEndpointID{
				LocalAddress: toTCPIPAddress(ip),
				LocalPort:    test.port,
			}
			_, target, ok := server.forwardTarget(id)
			assert.Equal(t, test.ok, ok)
			if test.ok {
				assert.Equal(t, net.JoinHostPort(ip.String(), strconv.Itoa(int(test.port))), target)
			}
		})
	}
}

func TestARPReply(t *testing.T) {
	_, peerFD := startTestServer(t, &testHyClient{}, time.Minute, nil)

	writeFrame(t, peerFD, buildARPRequest(testClientIP, testGatewayIP))
	frame := readFrame(t, peerFD, 5*time.Second)
	require.GreaterOrEqual(t, len(frame), header.EthernetMinimumSize+header.ARPSize)

	eth := header.Ethernet(frame[:header.EthernetMinimumSize])
	assert.Equal(t, header.ARPProtocolNumber, eth.Type())
	assert.Equal(t, tcpip.LinkAddress(string(testGatewayMAC[:])), eth.SourceAddress())
	assert.Equal(t, tcpip.LinkAddress(string(testClientMAC[:])), eth.DestinationAddress())

	arp := header.ARP(frame[header.EthernetMinimumSize:])
	require.True(t, arp.IsValid())
	assert.Equal(t, header.ARPReply, arp.Op())
	assert.Equal(t, testGatewayMAC[:], arp.HardwareAddressSender())
	assert.Equal(t, testGatewayIP.AsSlice(), arp.ProtocolAddressSender())
	assert.Equal(t, testClientMAC[:], arp.HardwareAddressTarget())
	assert.Equal(t, testClientIP.AsSlice(), arp.ProtocolAddressTarget())
}

func TestARPIgnoresNonGatewayTargets(t *testing.T) {
	_, peerFD := startTestServer(t, &testHyClient{}, time.Minute, nil)

	tests := []struct {
		name     string
		senderIP netip.Addr
		targetIP netip.Addr
	}{
		{
			name:     "another LAN address",
			senderIP: testClientIP,
			targetIP: netip.MustParseAddr("10.0.2.50"),
		},
		{
			name:     "WAN address",
			senderIP: testClientIP,
			targetIP: netip.MustParseAddr("1.2.3.4"),
		},
		{
			name:     "DHCP duplicate address probe",
			senderIP: netip.MustParseAddr("0.0.0.0"),
			targetIP: netip.MustParseAddr("10.0.2.50"),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			writeFrame(t, peerFD, buildARPRequestFrom(test.senderIP, testClientMAC, test.targetIP))
			expectNoFrame(t, peerFD, 200*time.Millisecond)
		})
	}

	// A request for the gateway itself must still be answered.
	writeFrame(t, peerFD, buildARPRequest(testClientIP, testGatewayIP))
	frame := readFrame(t, peerFD, 5*time.Second)
	require.GreaterOrEqual(t, len(frame), header.EthernetMinimumSize+header.ARPSize)
	eth := header.Ethernet(frame[:header.EthernetMinimumSize])
	require.Equal(t, header.ARPProtocolNumber, eth.Type())
	arp := header.ARP(frame[header.EthernetMinimumSize:])
	require.True(t, arp.IsValid())
	assert.Equal(t, header.ARPReply, arp.Op())
	assert.Equal(t, testGatewayIP.AsSlice(), arp.ProtocolAddressSender())
	assert.Equal(t, testClientIP.AsSlice(), arp.ProtocolAddressTarget())
}

func TestARPRequestUsesGatewaySenderAddress(t *testing.T) {
	hyUDP := newTestHyUDPConn()
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) { return hyUDP, nil },
	}
	_, peerFD := startTestServer(t, hy, time.Minute, nil)

	target := netip.MustParseAddr("198.51.100.10")
	writeFrame(t, peerFD, buildUDPFrame(testClientIP, testClientMAC, target, 40010, 53, []byte("query")))
	sent := receiveValue(t, hyUDP.sent, 5*time.Second)
	require.Equal(t, "198.51.100.10:53", sent.addr)

	// Replying to the client forces the gateway stack to resolve the client's
	// MAC address while sending a packet whose source IP is the WAN target.
	hyUDP.recv <- receivedDatagram{data: []byte("answer"), from: sent.addr}
	frame := readFrame(t, peerFD, 5*time.Second)
	require.GreaterOrEqual(t, len(frame), header.EthernetMinimumSize+header.ARPSize)

	eth := header.Ethernet(frame[:header.EthernetMinimumSize])
	require.Equal(t, header.ARPProtocolNumber, eth.Type())
	assert.Equal(t, tcpip.LinkAddress(string(testGatewayMAC[:])), eth.SourceAddress())
	assert.Equal(t, header.EthernetBroadcastAddress, eth.DestinationAddress())

	arp := header.ARP(frame[header.EthernetMinimumSize:])
	require.True(t, arp.IsValid())
	assert.Equal(t, header.ARPRequest, arp.Op())
	assert.Equal(t, testGatewayMAC[:], arp.HardwareAddressSender())
	assert.Equal(t, testGatewayIP.AsSlice(), arp.ProtocolAddressSender())
	assert.Equal(t, testClientIP.AsSlice(), arp.ProtocolAddressTarget())
}

func TestICMPEchoToGateway(t *testing.T) {
	server, peerFD := startTestServer(t, &testHyClient{}, time.Minute, nil)
	addNeighbor(t, server.netStack, testClientIP, testClientMAC)

	payload := []byte("ping-payload")
	writeFrame(t, peerFD, buildICMPEchoFrame(testClientIP, testGatewayIP, 0x1234, 7, payload))
	frame := readFrame(t, peerFD, 5*time.Second)
	require.GreaterOrEqual(t, len(frame), header.EthernetMinimumSize+header.IPv4MinimumSize+header.ICMPv4MinimumSize)

	eth := header.Ethernet(frame[:header.EthernetMinimumSize])
	assert.Equal(t, header.IPv4ProtocolNumber, eth.Type())
	assert.Equal(t, tcpip.LinkAddress(string(testGatewayMAC[:])), eth.SourceAddress())

	ip := header.IPv4(frame[header.EthernetMinimumSize:])
	require.True(t, ip.IsValid(len(frame)-header.EthernetMinimumSize))
	assert.Equal(t, toTCPIPAddress(testGatewayIP), ip.SourceAddress())
	assert.Equal(t, toTCPIPAddress(testClientIP), ip.DestinationAddress())
	assert.Equal(t, uint8(header.ICMPv4ProtocolNumber), ip.Protocol())

	icmpStart := header.EthernetMinimumSize + int(ip.HeaderLength())
	icmpHdr := header.ICMPv4(frame[icmpStart:])
	assert.Equal(t, header.ICMPv4EchoReply, icmpHdr.Type())
	assert.Equal(t, uint16(0x1234), icmpHdr.Ident())
	assert.Equal(t, uint16(7), icmpHdr.Sequence())
	assert.Equal(t, payload, []byte(icmpHdr[header.ICMPv4MinimumSize:]))
}

func TestTCPForwarding(t *testing.T) {
	events := newTestEventLogger()
	tcpTargets := make(chan string, 1)
	tcpPeers := make(chan net.Conn, 1)
	hy := &testHyClient{
		tcp: func(addr string) (net.Conn, error) {
			tcpTargets <- addr
			local, remote := net.Pipe()
			tcpPeers <- local
			return remote, nil
		},
	}
	_, peerFD := startTestServer(t, hy, time.Minute, events)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, netip.MustParseAddr("198.51.100.10"), testGatewayMAC)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: toTCPIPAddress(netip.MustParseAddr("198.51.100.10")),
		Port: 80,
	}, ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer conn.Close()

	assert.Equal(t, "198.51.100.10:80", receiveValue(t, tcpTargets, 5*time.Second))
	hyPeer := receiveValue(t, tcpPeers, 5*time.Second)
	defer hyPeer.Close()

	request := receiveValue(t, events.tcpRequest, 5*time.Second)
	assert.Equal(t, "10.0.2.2:", request.addr[:len("10.0.2.2:")])
	assert.Equal(t, "198.51.100.10:80", request.reqAddr)

	_, err = conn.Write([]byte("hello server"))
	require.NoError(t, err)
	buf := make([]byte, len("hello server"))
	_, err = io.ReadFull(hyPeer, buf)
	require.NoError(t, err)
	assert.Equal(t, "hello server", string(buf))

	_, err = hyPeer.Write([]byte("hello client"))
	require.NoError(t, err)
	buf = make([]byte, len("hello client"))
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "hello client", string(buf))

	_ = conn.Close()
	_ = hyPeer.Close()
	closed := receiveValue(t, events.tcpError, 5*time.Second)
	assert.Equal(t, "198.51.100.10:80", closed.reqAddr)
}

func TestTCPGatewayDestinationRejected(t *testing.T) {
	var tcpCalls atomic.Int32
	hy := &testHyClient{
		tcp: func(addr string) (net.Conn, error) {
			tcpCalls.Add(1)
			return nil, errors.New("should not be called")
		},
	}
	_, peerFD := startTestServer(t, hy, time.Minute, nil)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, testGatewayIP, testGatewayMAC)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: toTCPIPAddress(testGatewayIP),
		Port: 80,
	}, ipv4.ProtocolNumber)
	if err == nil {
		_ = conn.Close()
	}
	assert.Error(t, err)
	assert.Zero(t, tcpCalls.Load())
}

func TestUDPForwardingMultipleDatagramsAndResponse(t *testing.T) {
	events := newTestEventLogger()
	hyUDP := newTestHyUDPConn()
	var udpCalls atomic.Int32
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) {
			udpCalls.Add(1)
			return hyUDP, nil
		},
	}
	_, peerFD := startTestServer(t, hy, time.Minute, events)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	target := netip.MustParseAddr("198.51.100.10")
	addNeighbor(t, clientStack, target, testGatewayMAC)

	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 40000},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(target), Port: 53},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()

	_, err = udpConn.Write([]byte("query one"))
	require.NoError(t, err)
	sent := receiveValue(t, hyUDP.sent, 5*time.Second)
	assert.Equal(t, "query one", string(sent.data))
	assert.Equal(t, "198.51.100.10:53", sent.addr)
	request := receiveValue(t, events.udpRequest, 5*time.Second)
	assert.Equal(t, "10.0.2.2:40000", request.addr)

	hyUDP.recv <- receivedDatagram{data: []byte("answer one"), from: sent.addr}
	require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 1500)
	n, err := udpConn.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "answer one", string(buf[:n]))

	_, err = udpConn.Write([]byte("query two"))
	require.NoError(t, err)
	sent = receiveValue(t, hyUDP.sent, 5*time.Second)
	assert.Equal(t, "query two", string(sent.data))
	assert.Equal(t, int32(1), udpCalls.Load())
}

func TestUDPFlowIdleTimeout(t *testing.T) {
	hyUDP := newTestHyUDPConn()
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) { return hyUDP, nil },
	}
	server, peerFD := startTestServer(t, hy, 100*time.Millisecond, nil)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	target := netip.MustParseAddr("198.51.100.10")
	addNeighbor(t, clientStack, target, testGatewayMAC)

	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 40001},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(target), Port: 53},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()

	_, err = udpConn.Write([]byte("expire me"))
	require.NoError(t, err)
	receiveValue(t, hyUDP.sent, 5*time.Second)

	select {
	case <-hyUDP.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for UDP flow to expire")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		server.flowMu.Lock()
		active := len(server.udpFlows)
		server.flowMu.Unlock()
		if active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("UDP flow was not removed from active map")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUDPHyClientFailure(t *testing.T) {
	events := newTestEventLogger()
	udpErr := errors.New("server UDP disabled")
	var attempts atomic.Int32
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) {
			attempts.Add(1)
			return nil, udpErr
		},
	}
	server, peerFD := startTestServer(t, hy, time.Minute, events)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	target := netip.MustParseAddr("198.51.100.10")
	addNeighbor(t, clientStack, target, testGatewayMAC)

	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 40002},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(target), Port: 53},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()

	_, err = udpConn.Write([]byte("fail"))
	require.NoError(t, err)
	record := receiveValue(t, events.udpError, 5*time.Second)
	require.ErrorIs(t, record.err, udpErr)
	assert.Equal(t, int32(1), attempts.Load())

	deadline := time.Now().Add(5 * time.Second)
	for {
		server.flowMu.Lock()
		active := len(server.udpFlows)
		server.flowMu.Unlock()
		if active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("failed UDP flow was not removed from active map")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUDPGatewayDestinationDropped(t *testing.T) {
	var udpCalls atomic.Int32
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) {
			udpCalls.Add(1)
			return newTestHyUDPConn(), nil
		},
	}
	_, peerFD := startTestServer(t, hy, time.Minute, nil)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, testGatewayIP, testGatewayMAC)

	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 40003},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testGatewayIP), Port: 53},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()
	_, err = udpConn.Write([]byte("gateway udp"))
	require.NoError(t, err)

	// Give the stack a moment to process the packet and verify nothing was
	// forwarded to Hysteria.
	time.Sleep(100 * time.Millisecond)
	assert.Zero(t, udpCalls.Load())
}

func TestServerCloseIdempotentAndUnblocks(t *testing.T) {
	hyUDP := newTestHyUDPConn()
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) { return hyUDP, nil },
	}
	server, peerFD := startTestServer(t, hy, time.Minute, nil)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	target := netip.MustParseAddr("198.51.100.10")
	addNeighbor(t, clientStack, target, testGatewayMAC)

	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 40004},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(target), Port: 53},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()
	_, err = udpConn.Write([]byte("active"))
	require.NoError(t, err)
	receiveValue(t, hyUDP.sent, 5*time.Second)

	require.NoError(t, server.Close())
	require.NoError(t, server.Close())
	select {
	case <-hyUDP.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("active UDP flow was not closed on server shutdown")
	}
}
