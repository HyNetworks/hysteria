//go:build !linux

package tap

import (
	"fmt"
	"io"
	"net"
	"runtime"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

func createLinkEndpoint(name string, mtu uint32, mac net.HardwareAddr) (stack.LinkEndpoint, io.Closer, error) {
	return nil, nil, fmt.Errorf("TAP is not supported on %s", runtime.GOOS)
}
