//go:build linux

// These tests share the fdbased-based test harness from server_test.go, which
// is Linux-only in the pinned gVisor fork.

package tap

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/client"
)

var testForwardRemote = "198.51.100.10:80"

func TestTCPGatewayForwarder(t *testing.T) {
	tcpTargets := make(chan string, 4)
	tcpPeers := make(chan net.Conn, 4)
	hy := &testHyClient{
		tcp: func(addr string) (net.Conn, error) {
			tcpTargets <- addr
			local, remote := net.Pipe()
			tcpPeers <- local
			return remote, nil
		},
	}
	_, peerFD := startTestServerWithForwarders(t, hy, time.Minute, nil,
		[]TCPForwardingEntry{
			{
				Listen: netip.MustParseAddrPort("10.0.2.1:8080"),
				Remote: testForwardRemote,
			},
		},
		nil,
	)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, testGatewayIP, testGatewayMAC)
	external := netip.MustParseAddr("198.51.100.20")
	addNeighbor(t, clientStack, external, testGatewayMAC)

	dial := func(ip netip.Addr, port uint16) (*gonet.TCPConn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
			NIC:  1,
			Addr: toTCPIPAddress(ip),
			Port: port,
		}, ipv4.ProtocolNumber)
	}

	conn, err := dial(testGatewayIP, 8080)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	assert.Equal(t, testForwardRemote, receiveValue(t, tcpTargets, 5*time.Second))
	hyPeer := receiveValue(t, tcpPeers, 5*time.Second)
	defer hyPeer.Close()
	require.NoError(t, hyPeer.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Write([]byte("via gateway listener"))
	require.NoError(t, err)
	buf := make([]byte, len("via gateway listener"))
	_, err = io.ReadFull(hyPeer, buf)
	require.NoError(t, err)
	assert.Equal(t, "via gateway listener", string(buf))

	_, err = hyPeer.Write([]byte("response"))
	require.NoError(t, err)
	buf = make([]byte, len("response"))
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "response", string(buf))

	// Another destination on the same port still reaches the catch-all
	// forwarder, not the gateway listener.
	externalConn, err := dial(external, 8080)
	require.NoError(t, err)
	defer externalConn.Close()
	assert.Equal(t, "198.51.100.20:8080", receiveValue(t, tcpTargets, 5*time.Second))
	externalPeer := receiveValue(t, tcpPeers, 5*time.Second)
	_ = externalPeer.Close()

	// An unbound port on the gateway IP is rejected locally.
	_, err = dial(testGatewayIP, 9090)
	assert.Error(t, err)
	select {
	case target := <-tcpTargets:
		t.Fatalf("unexpected HyClient.TCP call for unbound gateway port: %s", target)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestGatewayDNSForwarders(t *testing.T) {
	tcpTargets := make(chan string, 1)
	tcpPeers := make(chan net.Conn, 1)
	hyUDP := newTestHyUDPConn()
	var udpCalls atomic.Int32
	hy := &testHyClient{
		tcp: func(addr string) (net.Conn, error) {
			tcpTargets <- addr
			local, remote := net.Pipe()
			tcpPeers <- local
			return remote, nil
		},
		udp: func() (client.HyUDPConn, error) {
			udpCalls.Add(1)
			return hyUDP, nil
		},
	}
	_, peerFD := startTestServerWithForwarders(t, hy, time.Minute, nil,
		[]TCPForwardingEntry{
			{
				Listen: netip.MustParseAddrPort("10.0.2.1:53"),
				Remote: "1.1.1.1:53",
			},
		},
		[]UDPForwardingEntry{
			{
				Listen:  netip.MustParseAddrPort("10.0.2.1:53"),
				Remote:  "1.1.1.1:53",
				Timeout: time.Minute,
			},
		},
	)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, testGatewayIP, testGatewayMAC)

	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00}
	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 40010},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testGatewayIP), Port: 53},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()
	require.NoError(t, udpConn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = udpConn.Write(query)
	require.NoError(t, err)
	udpSent := receiveValue(t, hyUDP.sent, 5*time.Second)
	assert.Equal(t, query, udpSent.data)
	assert.Equal(t, "1.1.1.1:53", udpSent.addr)
	assert.Equal(t, int32(1), udpCalls.Load())

	udpResponse := []byte("udp-dns-response")
	hyUDP.recv <- receivedDatagram{data: udpResponse, from: udpSent.addr}
	udpBuf := make([]byte, 1500)
	n, err := udpConn.Read(udpBuf)
	require.NoError(t, err)
	assert.Equal(t, udpResponse, udpBuf[:n])

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tcpConn, err := gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: toTCPIPAddress(testGatewayIP),
		Port: 53,
	}, ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer tcpConn.Close()
	require.NoError(t, tcpConn.SetDeadline(time.Now().Add(5*time.Second)))

	assert.Equal(t, "1.1.1.1:53", receiveValue(t, tcpTargets, 5*time.Second))
	tcpPeer := receiveValue(t, tcpPeers, 5*time.Second)
	defer tcpPeer.Close()
	require.NoError(t, tcpPeer.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = tcpConn.Write(query)
	require.NoError(t, err)
	tcpBuf := make([]byte, len(query))
	_, err = io.ReadFull(tcpPeer, tcpBuf)
	require.NoError(t, err)
	assert.Equal(t, query, tcpBuf)

	tcpResponse := []byte("tcp-dns-response")
	_, err = tcpPeer.Write(tcpResponse)
	require.NoError(t, err)
	tcpBuf = make([]byte, len(tcpResponse))
	_, err = io.ReadFull(tcpConn, tcpBuf)
	require.NoError(t, err)
	assert.Equal(t, tcpResponse, tcpBuf)
}

func TestUDPGatewayForwarderMultipleClients(t *testing.T) {
	var udpCalls atomic.Int32
	udpConns := make(chan *testHyUDPConn, 4)
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) {
			udpCalls.Add(1)
			conn := newTestHyUDPConn()
			udpConns <- conn
			return conn, nil
		},
	}
	_, peerFD := startTestServerWithForwarders(t, hy, time.Minute, nil, nil,
		[]UDPForwardingEntry{
			{
				Listen:  netip.MustParseAddrPort("10.0.2.1:5353"),
				Remote:  "1.1.1.1:53",
				Timeout: time.Minute,
			},
		},
	)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, testGatewayIP, testGatewayMAC)

	dialUDP := func(localPort uint16) *gonet.UDPConn {
		conn, err := gonet.DialUDP(clientStack,
			&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: localPort},
			&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testGatewayIP), Port: 5353},
			ipv4.ProtocolNumber)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		return conn
	}

	client1 := dialUDP(41001)
	client2 := dialUDP(41002)

	_, err := client1.Write([]byte("from client 1"))
	require.NoError(t, err)
	conn1 := receiveValue(t, udpConns, 5*time.Second)
	sent1 := receiveValue(t, conn1.sent, 5*time.Second)
	assert.Equal(t, "from client 1", string(sent1.data))
	assert.Equal(t, "1.1.1.1:53", sent1.addr)
	conn1.recv <- receivedDatagram{data: []byte("reply 1"), from: sent1.addr}
	buf := make([]byte, 1500)
	n, err := client1.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "reply 1", string(buf[:n]))

	_, err = client2.Write([]byte("from client 2"))
	require.NoError(t, err)
	conn2 := receiveValue(t, udpConns, 5*time.Second)
	sent2 := receiveValue(t, conn2.sent, 5*time.Second)
	assert.Equal(t, "from client 2", string(sent2.data))
	assert.Equal(t, "1.1.1.1:53", sent2.addr)
	conn2.recv <- receivedDatagram{data: []byte("reply 2"), from: sent2.addr}
	n, err = client2.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "reply 2", string(buf[:n]))
	assert.Equal(t, int32(2), udpCalls.Load())
}

func TestUDPGatewayForwarderTimeoutAndShutdown(t *testing.T) {
	var mu sync.Mutex
	var conns []*testHyUDPConn
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) {
			conn := newTestHyUDPConn()
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			return conn, nil
		},
	}
	server, peerFD := startTestServerWithForwarders(t, hy, time.Minute, nil, nil,
		[]UDPForwardingEntry{
			{
				Listen:  netip.MustParseAddrPort("10.0.2.1:5353"),
				Remote:  "1.1.1.1:53",
				Timeout: 100 * time.Millisecond,
			},
		},
	)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, testGatewayIP, testGatewayMAC)

	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 42001},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testGatewayIP), Port: 5353},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()
	_, err = udpConn.Write([]byte("expire"))
	require.NoError(t, err)

	var first *testHyUDPConn
	deadline := time.Now().Add(5 * time.Second)
	for first == nil {
		mu.Lock()
		if len(conns) > 0 {
			first = conns[0]
		}
		mu.Unlock()
		if first != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for UDP forwarding session")
		}
		time.Sleep(time.Millisecond)
	}
	receiveValue(t, first.sent, 5*time.Second)

	select {
	case <-first.closed:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for forwarding UDP session to expire")
	}

	// A new datagram creates a new session, which shutdown must close.
	deadline = time.Now().Add(5 * time.Second)
	var second *testHyUDPConn
	for second == nil {
		_, err = udpConn.Write([]byte("before shutdown"))
		require.NoError(t, err)
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		if len(conns) > 1 {
			second = conns[1]
		}
		mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for new UDP forwarding session")
		}
	}
	receiveValue(t, second.sent, 5*time.Second)

	require.NoError(t, server.Close())
	select {
	case <-second.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("active forwarding UDP session was not closed on shutdown")
	}
}

func TestUDPGatewayForwarderUnboundPortDropped(t *testing.T) {
	var udpCalls atomic.Int32
	hy := &testHyClient{
		udp: func() (client.HyUDPConn, error) {
			udpCalls.Add(1)
			return newTestHyUDPConn(), nil
		},
	}
	_, peerFD := startTestServerWithForwarders(t, hy, time.Minute, nil, nil,
		[]UDPForwardingEntry{
			{
				Listen:  netip.MustParseAddrPort("10.0.2.1:5353"),
				Remote:  "1.1.1.1:53",
				Timeout: time.Minute,
			},
		},
	)
	clientStack := newTestClientStack(t, peerFD, testClientMAC, testClientIP, 24)
	addNeighbor(t, clientStack, testGatewayIP, testGatewayMAC)

	udpConn, err := gonet.DialUDP(clientStack,
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testClientIP), Port: 43001},
		&tcpip.FullAddress{NIC: 1, Addr: toTCPIPAddress(testGatewayIP), Port: 9999},
		ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()
	_, err = udpConn.Write([]byte("unbound gateway port"))
	require.NoError(t, err)

	time.Sleep(100 * time.Millisecond)
	assert.Zero(t, udpCalls.Load())
}
