//go:build !linux

package obfs

// UDP GSO (UDP_SEGMENT) is Linux-only. On other platforms quic-go never sends
// GSO batches, so this is a no-op that reports "no GSO cmsg found".
func splitGSOOOB(oob []byte) (segSize int, patched, stripped []byte, ok bool) {
	return 0, oob, oob, false
}
