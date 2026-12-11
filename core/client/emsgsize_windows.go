//go:build windows

package client

import (
	"errors"
	"syscall"
)

const wsaEMsgSize = syscall.Errno(10040)

func isSendMsgSizeErr(err error) bool {
	return errors.Is(err, wsaEMsgSize) || errors.Is(err, syscall.EMSGSIZE)
}
