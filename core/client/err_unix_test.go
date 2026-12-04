//go:build !windows

package client

import "syscall"

func testSendMsgSizeErr() error {
	return syscall.EMSGSIZE
}
