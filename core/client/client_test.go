package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type mtuLimitedPacketConn struct {
	net.PacketConn
	maxPayload int
}

func (c *mtuLimitedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.maxPayload > 0 && len(p) > c.maxPayload {
		return 0, testSendMsgSizeErr()
	}
	return c.PacketConn.WriteTo(p, addr)
}

func startTestAuthServer(t *testing.T) net.Addr {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	tlsCfg := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	})
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udpConn.Close() })

	tr := &quic.Transport{Conn: udpConn}
	t.Cleanup(func() { _ = tr.Close() })

	ln, err := tr.Listen(tlsCfg, &quic.Config{
		EnableDatagrams:      true,
		MaxDatagramFrameSize: protocol.MaxDatagramFrameSize,
		DisablePathManager:   true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	h3 := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			protocol.AuthResponseToHeader(w.Header(), protocol.AuthResponse{UDPEnabled: true})
			w.WriteHeader(protocol.StatusAuthOK)
		}),
	}
	go func() {
		_ = h3.ServeListener(ln)
	}()

	return udpConn.LocalAddr()
}

type testConnFactory struct {
	maxPayload int
}

func (f *testConnFactory) New(net.Addr) (net.PacketConn, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	return &mtuLimitedPacketConn{
		PacketConn: conn,
		maxPayload: f.maxPayload,
	}, nil
}

func TestClientHandshakeEMSGSIZE(t *testing.T) {
	serverAddr := startTestAuthServer(t)

	t.Run("default ChromeParrot surfaces payload size on EMSGSIZE", func(t *testing.T) {
		c, _, err := NewClient(&Config{
			ConnFactory: &testConnFactory{maxPayload: 1240},
			ServerAddr:  serverAddr,
			TLSConfig:   TLSConfig{InsecureSkipVerify: true},
		})
		require.Nil(t, c)
		var connectErr coreErrs.ConnectError
		require.ErrorAs(t, err, &connectErr)
		assert.True(t, errors.Is(err, testSendMsgSizeErr()), "expected send msg size error, got: %v", err)
		assert.ErrorContains(t, err, "1250")
		assert.ErrorContains(t, err, "exceeds local/path MTU")
	})

	t.Run("fallback to 1200 succeeds when ChromeParrot disabled and MTU fits 1200", func(t *testing.T) {
		c, _, err := NewClient(&Config{
			ConnFactory: &testConnFactory{maxPayload: 1240},
			ServerAddr:  serverAddr,
			TLSConfig:   TLSConfig{InsecureSkipVerify: true},
			QUICConfig:  QUICConfig{DisableChromeParrot: true},
		})
		require.NoError(t, err)
		require.NotNil(t, c)
		require.NoError(t, c.Close())
	})

	t.Run("EMSGSIZE on 1200 fallback is surfaced instead of bare timeout", func(t *testing.T) {
		c, _, err := NewClient(&Config{
			ConnFactory: &testConnFactory{maxPayload: 1180},
			ServerAddr:  serverAddr,
			TLSConfig:   TLSConfig{InsecureSkipVerify: true},
			QUICConfig:  QUICConfig{DisableChromeParrot: true},
		})
		require.Nil(t, c)
		var connectErr coreErrs.ConnectError
		require.ErrorAs(t, err, &connectErr)
		assert.True(t, errors.Is(err, testSendMsgSizeErr()), "expected send msg size error, got: %v", err)
		assert.ErrorContains(t, err, "1200")
		assert.ErrorContains(t, err, "exceeds local/path MTU")
	})

	t.Run("recovered fallback does not mislabel dead-server timeout as EMSGSIZE", func(t *testing.T) {
		deadConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		deadAddr := deadConn.LocalAddr()
		require.NoError(t, deadConn.Close())

		c, _, err := NewClient(&Config{
			ConnFactory: &testConnFactory{maxPayload: 1240},
			ServerAddr:  deadAddr,
			TLSConfig:   TLSConfig{InsecureSkipVerify: true},
			QUICConfig:  QUICConfig{DisableChromeParrot: true},
		})
		require.Nil(t, c)
		var connectErr coreErrs.ConnectError
		require.ErrorAs(t, err, &connectErr)
		assert.False(t, errors.Is(err, testSendMsgSizeErr()))
		assert.NotContains(t, err.Error(), "exceeds local/path MTU")
	})

	t.Run("explicit InitialPacketSize fits low MTU", func(t *testing.T) {
		c, _, err := NewClient(&Config{
			ConnFactory: &testConnFactory{maxPayload: 1360},
			ServerAddr:  serverAddr,
			TLSConfig:   TLSConfig{InsecureSkipVerify: true},
			QUICConfig: QUICConfig{
				DisableChromeParrot: true,
				InitialPacketSize:   1350,
			},
		})
		require.NoError(t, err)
		require.NotNil(t, c)
		require.NoError(t, c.Close())
	})

	t.Run("explicit InitialPacketSize exceeding MTU surfaces payload size and EMSGSIZE", func(t *testing.T) {
		c, _, err := NewClient(&Config{
			ConnFactory: &testConnFactory{maxPayload: 1300},
			ServerAddr:  serverAddr,
			TLSConfig:   TLSConfig{InsecureSkipVerify: true},
			QUICConfig: QUICConfig{
				DisableChromeParrot: true,
				InitialPacketSize:   1400,
			},
		})
		require.Nil(t, c)
		var connectErr coreErrs.ConnectError
		require.ErrorAs(t, err, &connectErr)
		assert.True(t, errors.Is(err, testSendMsgSizeErr()), "expected send msg size error, got: %v", err)
		assert.ErrorContains(t, err, "1400")
		assert.ErrorContains(t, err, "exceeds local/path MTU")
	})
}

type mockOOBConn struct {
	*net.UDPConn
	writeMsgErr error
}

func (m *mockOOBConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if m.writeMsgErr != nil {
		return 0, 0, m.writeMsgErr
	}
	return len(b), 0, nil
}

func TestWrapHandshakePacketConnCapabilitiesAndOOBTracking(t *testing.T) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer udpConn.Close()

	wrapped, tracker := wrapHandshakePacketConn(udpConn)
	_, ok := wrapped.(quic.OOBCapablePacketConn)
	assert.True(t, ok, "wrapped *net.UDPConn must preserve quic.OOBCapablePacketConn")
	_, ok = wrapped.(writeBufferSetter)
	assert.True(t, ok, "wrapped *net.UDPConn must preserve SetWriteBuffer")

	oobMock := &mockOOBConn{UDPConn: udpConn, writeMsgErr: testSendMsgSizeErr()}
	oobWrapped, oobTracker := wrapHandshakePacketConn(oobMock)
	oobCapable, ok := oobWrapped.(quic.OOBCapablePacketConn)
	require.True(t, ok)

	_, _, err = oobCapable.WriteMsgUDP(make([]byte, 1280), nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	require.ErrorIs(t, err, testSendMsgSizeErr())
	wrappedErr := oobTracker.wrapConnectError(errors.New("timeout: no recent network activity"))
	assert.ErrorIs(t, wrappedErr, testSendMsgSizeErr())
	assert.ErrorContains(t, wrappedErr, "1280")
	assert.ErrorContains(t, wrappedErr, "exceeds local/path MTU")

	// Once a >=1200-byte datagram succeeds, prior EMSGSIZE is cleared.
	oobMock.writeMsgErr = nil
	_, _, err = oobCapable.WriteMsgUDP(make([]byte, 1200), nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	require.NoError(t, err)
	plainErr := errors.New("unrelated failure")
	assert.Equal(t, plainErr, oobTracker.wrapConnectError(plainErr))

	// Post-handshake writes are ignored even if they fail with EMSGSIZE (e.g. PMTUD probes).
	tracker.finish()
	oobTracker.finish()
	oobMock.writeMsgErr = testSendMsgSizeErr()
	_, _, _ = oobCapable.WriteMsgUDP(make([]byte, 1452), nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	assert.Equal(t, plainErr, oobTracker.wrapConnectError(plainErr))
}
