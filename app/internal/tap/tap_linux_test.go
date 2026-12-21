//go:build linux

package tap

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/internal/utils_test"
)

// TestTAPDevicePrivileged exercises real TAP creation when the test has the
// capabilities to do so. It is skipped in unprivileged or containerized runs.
func TestTAPDevicePrivileged(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN")
	}
	name := fmt.Sprintf("hytst%d", os.Getpid()%100000)
	dev, err := openTAP(name, 1500)
	if err != nil {
		t.Skipf("cannot create TAP interface: %v", err)
	}
	require.NoError(t, dev.Close())

	server := &Server{
		HyClient:     &utils_test.MockEchoHyClient{},
		IfName:       name,
		MTU:          1500,
		Timeout:      time.Minute,
		GatewayIPv4:  testGatewayIP,
		PrefixLength: 24,
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve()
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
	case err := <-serveDone:
		require.NoError(t, err)
		t.Fatal("TAP server stopped before Close")
	default:
	}

	require.NoError(t, server.Close())
	require.NoError(t, <-serveDone)
}
