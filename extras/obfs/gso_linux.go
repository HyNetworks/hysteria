//go:build linux

package obfs

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// splitGSOOOB inspects a socket control message buffer for a Linux UDP_SEGMENT
// (UDP GSO) cmsg.
//
// If found, it returns:
//   - segSize: the original GSO segment size carried by the cmsg,
//   - patched: a copy of oob with the UDP_SEGMENT value increased by
//     smSaltLen (each obfuscated segment is smSaltLen bytes longer),
//   - stripped: a copy of oob with the UDP_SEGMENT cmsg removed,
//   - ok: true.
//
// Otherwise it returns ok=false and the original oob slice.
func splitGSOOOB(oob []byte) (segSize int, patched, stripped []byte, ok bool) {
	if len(oob) == 0 {
		return 0, oob, oob, false
	}
	hdrLen := unix.CmsgLen(0)
	off := 0
	for off+hdrLen <= len(oob) {
		hdr, data, rem, err := unix.ParseOneSocketControlMessage(oob[off:])
		if err != nil {
			break
		}
		chunkEnd := len(oob) - len(rem)
		if chunkEnd <= off {
			break
		}
		if int(hdr.Level) == unix.IPPROTO_UDP && int(hdr.Type) == unix.UDP_SEGMENT && len(data) >= 2 {
			seg := int(binary.NativeEndian.Uint16(data))
			patched = make([]byte, len(oob))
			copy(patched, oob)
			binary.NativeEndian.PutUint16(patched[off+hdrLen:], uint16(seg+smSaltLen))
			stripped = make([]byte, 0, len(oob)-(chunkEnd-off))
			stripped = append(stripped, oob[:off]...)
			stripped = append(stripped, oob[chunkEnd:]...)
			return seg, patched, stripped, true
		}
		if len(rem) == 0 {
			break
		}
		off = chunkEnd
	}
	return 0, oob, oob, false
}
