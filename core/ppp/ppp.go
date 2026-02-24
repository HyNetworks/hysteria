package ppp

import (
	"errors"
	"fmt"
)

// PPPDataIO abstracts PPP data frame transport.
// Two implementations exist: datagram-based (QUIC datagrams) and
// multi-stream-based (N parallel QUIC streams with per-flow hashing).
type PPPDataIO interface {
	SendData(frame []byte) error
	ReceiveData() ([]byte, error)
	Close() error
}

// MaxFrameSizer is implemented by transports that can report the largest frame
// they will currently accept. For QUIC datagrams this tracks Path MTU discovery,
// so it starts small and grows as the path is probed.
type MaxFrameSizer interface {
	// MaxFrameSize returns the current per-frame ceiling, or 0 if unknown.
	MaxFrameSize() int
}

// FrameTooLargeError reports that one frame exceeded what the transport can
// carry right now, so it cannot be sent whole. The caller drops the frame or
// sends it in smaller frames -- the transport is healthy and smaller frames
// still go through -- and must not treat it as session failure.
// MaxSize is the largest frame that would currently fit.
type FrameTooLargeError struct {
	FrameSize int
	MaxSize   int
}

func (e *FrameTooLargeError) Error() string {
	return fmt.Sprintf("ppp: frame of %d bytes exceeds the transport limit of %d", e.FrameSize, e.MaxSize)
}

func (e *FrameTooLargeError) Is(target error) bool {
	_, ok := target.(*FrameTooLargeError)
	return ok
}

// IsFrameTooLarge reports whether err means a single frame did not fit, as
// opposed to the transport being gone.
func IsFrameTooLarge(err error) bool {
	var e *FrameTooLargeError
	return errors.As(err, &e)
}

// CapReassembly is the capability bit a side sets when it reassembles PPP
// fragment frames: a frame the datagram budget refuses may then be sent to it
// as several smaller frames, which it joins again before its PPP endpoint sees
// them. A side splits only towards a peer that declared this bit.
const CapReassembly uint8 = 0x01

// CapsMarkerLen is the length in octets of a capability marker.
const CapsMarkerLen = 3

// capsMarkerLead is the first octet of a capability marker. Padding is
// otherwise drawn from letters and digits only, so padding written without a
// marker can never be read as one.
const capsMarkerLead = '#'

const capsHexDigits = "0123456789abcdef"

// CapsMarker returns the marker that declares caps: '#' and the mask as two
// lower-case hexadecimal digits. It occupies the first octets of the padding of
// a PPP request or response. A receiver that does not know the marker discards
// it with the rest of the padding, which is what makes the declaration safe to
// send to any peer.
func CapsMarker(caps uint8) [CapsMarkerLen]byte {
	return [CapsMarkerLen]byte{capsMarkerLead, capsHexDigits[caps>>4], capsHexDigits[caps&0x0F]}
}

// ParseCapsMarker returns the capability mask declared at the start of padding.
// Padding that is too short, does not start with '#', or does not carry two
// lower-case hexadecimal digits declares nothing, so the result is 0. Octets
// after the marker are not looked at.
func ParseCapsMarker(padding []byte) uint8 {
	if len(padding) < CapsMarkerLen || padding[0] != capsMarkerLead {
		return 0
	}
	hi, okHi := capsHexValue(padding[1])
	lo, okLo := capsHexValue(padding[2])
	if !okHi || !okLo {
		return 0
	}
	return hi<<4 | lo
}

func capsHexValue(c byte) (uint8, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

// SessionParams describes a requested PPP session. It travels from the server's
// stream handler to whichever PPPRequestHandler is configured.
type SessionParams struct {
	// DataStreams is 0 for datagram mode, or the number of reliable streams.
	DataStreams int
	// ClientMaxFrame is the largest frame the client's transport reported it can
	// carry, measured after Path MTU discovery settled. 0 when unknown.
	ClientMaxFrame int
	// ServerMaxFrame is the same figure for this server's transport.
	ServerMaxFrame int
	// Fragment reports that the session uses datagrams and the client declared
	// CapReassembly in its request. A handler whose own relay reassembles
	// declares the same bit in its response; it may then send the client
	// fragment frames, and it may give its PPP endpoint a link figure above what
	// one datagram carries. A handler that does not reassemble answers without
	// the bit, and the client then never sends it a fragment.
	Fragment bool
}

// EffectiveMTU returns the PPP MTU that fits both directions, or 0 when neither
// side reported a figure. The PPP header (address, control and protocol) rides
// inside every frame, so it comes off the top.
func (p SessionParams) EffectiveMTU(pppHeader int) int {
	budget := p.ClientMaxFrame
	if p.ServerMaxFrame > 0 && (budget == 0 || p.ServerMaxFrame < budget) {
		budget = p.ServerMaxFrame
	}
	if budget <= pppHeader {
		return 0
	}
	return budget - pppHeader
}
