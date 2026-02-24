package pppbridge

import (
	"io"
	"math/rand"

	"github.com/apernet/hysteria/core/v2/ppp"
	"github.com/apernet/quic-go/quicvarint"
)

const (
	pppRespPaddingMin = 128
	pppRespPaddingMax = 1024
	paddingChars      = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func randomPadding(min, max int) string {
	n := min + rand.Intn(max-min)
	bs := make([]byte, n)
	for i := range bs {
		bs[i] = paddingChars[rand.Intn(len(paddingChars))]
	}
	return string(bs)
}

// responseCaps returns the capability mask a handler of this package declares
// in its PPP response. Its relay reassembles PPP fragment frames, so it
// declares ppp.CapReassembly whenever the client did and the session uses
// datagrams, which is what params.Fragment says.
func responseCaps(params ppp.SessionParams) uint8 {
	if params.Fragment {
		return ppp.CapReassembly
	}
	return 0
}

// writePPPResponse writes a PPP response: the status, a message, the data
// stream count, the measured link MTU and the padding.
//
// A non-zero caps is declared with a capability marker in the first octets of
// the padding (see ppp.CapsMarker); the padding keeps its usual length. A
// client that does not know the marker discards it with the padding. A zero
// mask writes no marker, which is what every refusal sends.
func writePPPResponse(w io.Writer, ok bool, msg string, dataStreams, mtu int, caps uint8) error {
	padding := []byte(randomPadding(pppRespPaddingMin, pppRespPaddingMax))
	if caps != 0 {
		marker := ppp.CapsMarker(caps)
		copy(padding, marker[:])
	}
	var buf []byte
	if ok {
		buf = append(buf, 0)
	} else {
		buf = append(buf, 1)
	}
	buf = quicvarint.Append(buf, uint64(len(msg)))
	buf = append(buf, msg...)
	buf = quicvarint.Append(buf, uint64(dataStreams))
	buf = quicvarint.Append(buf, uint64(mtu))
	buf = quicvarint.Append(buf, uint64(len(padding)))
	buf = append(buf, padding...)
	_, err := w.Write(buf)
	return err
}
