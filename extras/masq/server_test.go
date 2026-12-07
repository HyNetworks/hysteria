package masq

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

func dialWhenReady(t *testing.T, dial func() (net.Conn, error)) net.Conn {
	t.Helper()
	var conn net.Conn
	require.Eventually(t, func() bool {
		var err error
		conn, err = dial()
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func connectStatus(t *testing.T, conn net.Conn) int {
	t.Helper()
	_, err := conn.Write([]byte("CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	return resp.StatusCode
}

func newTestServer() *MasqTCPServer {
	return &MasqTCPServer{
		QUICPort: 443,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("hello"))
		}),
	}
}

func TestMasqTCPServerRejectsConnectHTTP(t *testing.T) {
	s := newTestServer()
	addr := freeAddr(t)
	go func() { _ = s.ListenAndServeHTTP(addr) }()

	conn := dialWhenReady(t, func() (net.Conn, error) { return net.Dial("tcp", addr) })
	assert.Equal(t, http.StatusMethodNotAllowed, connectStatus(t, conn))
}

func TestMasqTCPServerRejectsConnectHTTPS(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()

	s := newTestServer()
	s.TLSConfig = &tls.Config{Certificates: ts.TLS.Certificates}
	addr := freeAddr(t)
	go func() { _ = s.ListenAndServeHTTPS(addr) }()

	conn := dialWhenReady(t, func() (net.Conn, error) {
		return tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	})
	assert.Equal(t, http.StatusMethodNotAllowed, connectStatus(t, conn))
}
