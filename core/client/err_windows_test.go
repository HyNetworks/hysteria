//go:build windows

package client

import "syscall"

func testSendMsgSizeErr() error {
	// WSAEMSGSIZE (10040) as returned by Winsock / golang.org/x/sys/windows.
	return syscall.Errno(10040)
}
