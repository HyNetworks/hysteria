//go:build linux

package tap

import (
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/link/fdbased"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"golang.org/x/sys/unix"
)

const tunDevicePath = "/dev/net/tun"

type tapDevice struct {
	fd        int
	name      string
	closeOnce sync.Once
	closeErr  error
}

func (d *tapDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closeErr = unix.Close(d.fd)
	})
	return d.closeErr
}

func createLinkEndpoint(name string, mtu uint32, mac net.HardwareAddr) (stack.LinkEndpoint, io.Closer, error) {
	dev, err := openTAP(name, mtu)
	if err != nil {
		return nil, nil, err
	}
	ep, err := fdbased.New(&fdbased.Options{
		FDs:                []int{dev.fd},
		MTU:                mtu,
		EthernetHeader:     true,
		Address:            tcpip.LinkAddress(string(mac)),
		PacketDispatchMode: fdbased.Readv,
	})
	if err != nil {
		_ = dev.Close()
		return nil, nil, fmt.Errorf("create fdbased endpoint: %w", err)
	}
	return ep, dev, nil
}

func openTAP(name string, mtu uint32) (*tapDevice, error) {
	fd, err := unix.Open(tunDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunDevicePath, err)
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("invalid interface name %q: %w", name, err)
	}
	ifr.SetUint16(uint16(unix.IFF_TAP | unix.IFF_NO_PI))
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %q: %w", name, err)
	}
	actualName := ifr.Name()

	ctl, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("open control socket: %w", err)
	}
	defer unix.Close(ctl)

	mtuReq, err := unix.NewIfreq(actualName)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("invalid interface name %q: %w", actualName, err)
	}
	mtuReq.SetUint32(mtu)
	if err := unix.IoctlIfreq(ctl, unix.SIOCSIFMTU, mtuReq); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set MTU on %q: %w", actualName, err)
	}

	flagsReq, err := unix.NewIfreq(actualName)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("invalid interface name %q: %w", actualName, err)
	}
	if err := unix.IoctlIfreq(ctl, unix.SIOCGIFFLAGS, flagsReq); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("get flags on %q: %w", actualName, err)
	}
	flagsReq.SetUint16(flagsReq.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(ctl, unix.SIOCSIFFLAGS, flagsReq); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bring up %q: %w", actualName, err)
	}

	return &tapDevice{fd: fd, name: actualName}, nil
}
