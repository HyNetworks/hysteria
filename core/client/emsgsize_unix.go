//go:build !windows

package client

import (
	"errors"
	"syscall"
)

func isSendMsgSizeErr(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}
