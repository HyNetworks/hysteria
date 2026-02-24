package protocol

import (
	"math/rand"

	"github.com/apernet/hysteria/core/v2/ppp"
)

const (
	paddingChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// padding specifies a half-open range [Min, Max).
type padding struct {
	Min int
	Max int
}

func (p padding) String() string {
	n := p.Min + rand.Intn(p.Max-p.Min)
	bs := make([]byte, n)
	for i := range bs {
		bs[i] = paddingChars[rand.Intn(len(paddingChars))]
	}
	return string(bs)
}

// WithCaps returns padding whose first octets are the capability marker for
// caps. The length is drawn exactly as String draws it, so a message that
// declares capabilities is no longer or shorter than one that does not. A zero
// mask writes no marker: the padding is then what String returns.
//
// The range must be at least ppp.CapsMarkerLen wide at its low end, which both
// PPP ranges are.
func (p padding) WithCaps(caps uint8) string {
	s := p.String()
	if caps == 0 {
		return s
	}
	marker := ppp.CapsMarker(caps)
	return string(marker[:]) + s[len(marker):]
}

var (
	authRequestPadding  = padding{Min: 256, Max: 2048}
	authResponsePadding = padding{Min: 256, Max: 2048}
	tcpRequestPadding   = padding{Min: 64, Max: 512}
	tcpResponsePadding  = padding{Min: 128, Max: 1024}
	pppRequestPadding   = padding{Min: 64, Max: 512}
	pppResponsePadding  = padding{Min: 128, Max: 1024}
)
