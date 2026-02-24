package protocol

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/ppp"

	"github.com/apernet/quic-go/quicvarint"
)

// legacyReadPPPRequest is the request parser of a build that does not know the
// capability marker: it discards the padding without looking at it. A build
// with this parser must accept every request a present client writes.
func legacyReadPPPRequest(r io.Reader) (dataStreams, maxFrameSize int, err error) {
	bReader := quicvarint.NewReader(r)
	ds, err := quicvarint.Read(bReader)
	if err != nil {
		return 0, 0, err
	}
	if ds > MaxPPPDataStreams {
		return 0, 0, errors.ProtocolError{Message: "invalid dataStreams value"}
	}
	mfs, err := quicvarint.Read(bReader)
	if err != nil {
		return 0, 0, err
	}
	if mfs > MaxPPPFrameSize {
		return 0, 0, errors.ProtocolError{Message: "invalid maxFrameSize value"}
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return 0, 0, err
	}
	if paddingLen > MaxPaddingLength {
		return 0, 0, errors.ProtocolError{Message: "invalid padding length"}
	}
	if paddingLen > 0 {
		if _, err = io.CopyN(io.Discard, r, int64(paddingLen)); err != nil {
			return 0, 0, err
		}
	}
	return int(ds), int(mfs), nil
}

// legacyReadPPPResponse is the response parser of a build that does not know
// the capability marker.
func legacyReadPPPResponse(r io.Reader) (ok bool, msg string, dataStreams, mtu int, err error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return false, "", 0, 0, err
	}
	bReader := quicvarint.NewReader(r)
	msgLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, err
	}
	if msgLen > MaxMessageLength {
		return false, "", 0, 0, errors.ProtocolError{Message: "invalid message length"}
	}
	var msgBuf []byte
	if msgLen > 0 {
		msgBuf = make([]byte, msgLen)
		if _, err = io.ReadFull(r, msgBuf); err != nil {
			return false, "", 0, 0, err
		}
	}
	ds, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, err
	}
	if ds > MaxPPPDataStreams {
		return false, "", 0, 0, errors.ProtocolError{Message: "invalid dataStreams value"}
	}
	rawMTU, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, err
	}
	if rawMTU > MaxPPPFrameSize {
		return false, "", 0, 0, errors.ProtocolError{Message: "invalid mtu value"}
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, err
	}
	if paddingLen > MaxPaddingLength {
		return false, "", 0, 0, errors.ProtocolError{Message: "invalid padding length"}
	}
	if paddingLen > 0 {
		if _, err = io.CopyN(io.Discard, r, int64(paddingLen)); err != nil {
			return false, "", 0, 0, err
		}
	}
	return status[0] == 0, string(msgBuf), int(ds), int(rawMTU), nil
}

// requestWithPadding builds the body of a PPP request, without the frame type,
// around the given padding.
func requestWithPadding(dataStreams, maxFrameSize int, padding string) []byte {
	var b []byte
	b = quicvarint.Append(b, uint64(dataStreams))
	b = quicvarint.Append(b, uint64(maxFrameSize))
	b = quicvarint.Append(b, uint64(len(padding)))
	return append(b, padding...)
}

// responseWithPadding builds an accepting PPP response around the given padding.
func responseWithPadding(msg string, dataStreams, mtu int, padding string) []byte {
	b := []byte{0}
	b = quicvarint.Append(b, uint64(len(msg)))
	b = append(b, msg...)
	b = quicvarint.Append(b, uint64(dataStreams))
	b = quicvarint.Append(b, uint64(mtu))
	b = quicvarint.Append(b, uint64(len(padding)))
	return append(b, padding...)
}

// requestBody strips the frame type a written request starts with, which the
// stream hijacker consumes before the request is parsed.
func requestBody(t *testing.T, written []byte) []byte {
	t.Helper()
	r := bytes.NewReader(written)
	ft, err := quicvarint.Read(r)
	if err != nil {
		t.Fatalf("reading the frame type: %v", err)
	}
	if ft != FrameTypePPPRequest {
		t.Fatalf("frame type = %#x, want %#x", ft, FrameTypePPPRequest)
	}
	return written[len(written)-r.Len():]
}

func TestCapsMarkerRoundTripsEveryMask(t *testing.T) {
	for mask := 0; mask <= 0xFF; mask++ {
		marker := ppp.CapsMarker(uint8(mask))
		if marker[0] != '#' {
			t.Fatalf("mask %#02x: marker starts with %q, want '#'", mask, marker[0])
		}
		if got := ppp.ParseCapsMarker(marker[:]); got != uint8(mask) {
			t.Fatalf("mask %#02x: parsed back as %#02x", mask, got)
		}
		if strings.ToLower(string(marker[1:])) != string(marker[1:]) {
			t.Fatalf("mask %#02x: marker %q is not lower-case", mask, marker[:])
		}
	}
}

// The first octet of a marker must be one that padding without a marker never
// contains, or a build that writes plain padding could be read as declaring a
// capability.
func TestCapsMarkerLeadIsOutsideThePaddingAlphabet(t *testing.T) {
	marker := ppp.CapsMarker(ppp.CapReassembly)
	if strings.IndexByte(paddingChars, marker[0]) >= 0 {
		t.Fatalf("marker lead %q is a padding character", marker[0])
	}
	for i := 0; i < 2000; i++ {
		if got := ppp.ParseCapsMarker([]byte(pppRequestPadding.String())); got != 0 {
			t.Fatalf("plain request padding parsed as mask %#02x", got)
		}
		if got := ppp.ParseCapsMarker([]byte(pppResponsePadding.String())); got != 0 {
			t.Fatalf("plain response padding parsed as mask %#02x", got)
		}
	}
}

func TestParseCapsMarkerRejectsEverythingThatIsNotAMarker(t *testing.T) {
	tests := []struct {
		name    string
		padding string
		want    uint8
	}{
		{"empty", "", 0},
		{"lead only", "#", 0},
		{"lead and one digit", "#0", 0},
		{"alphanumeric", "a1b2c3", 0},
		{"digits without the lead", "01x", 0},
		{"upper-case digit", "#0A", 0},
		{"upper-case first digit", "#F1", 0},
		{"letter past f", "#0g", 0},
		{"second lead", "##1", 0},
		{"space", "# 1", 0},
		{"marker not at the start", "x#01", 0},
		{"exact marker", "#01", 0x01},
		{"marker then padding", "#01abcdef", 0x01},
		{"every bit", "#ff", 0xFF},
		{"unknown bits are kept", "#a2", 0xA2},
		{"zero mask", "#00", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ppp.ParseCapsMarker([]byte(tt.padding)); got != tt.want {
				t.Errorf("ParseCapsMarker(%q) = %#02x, want %#02x", tt.padding, got, tt.want)
			}
		})
	}
}

func TestPaddingWithCapsKeepsLengthRangeAndAlphabet(t *testing.T) {
	for _, p := range []padding{pppRequestPadding, pppResponsePadding} {
		for i := 0; i < 500; i++ {
			s := p.WithCaps(ppp.CapReassembly)
			if len(s) < p.Min || len(s) >= p.Max {
				t.Fatalf("length %d is outside [%d, %d)", len(s), p.Min, p.Max)
			}
			if s[:ppp.CapsMarkerLen] != "#01" {
				t.Fatalf("padding starts with %q, want the marker #01", s[:ppp.CapsMarkerLen])
			}
			for _, c := range []byte(s[ppp.CapsMarkerLen:]) {
				if strings.IndexByte(paddingChars, c) < 0 {
					t.Fatalf("octet %q after the marker is not a padding character", c)
				}
			}
		}
		for i := 0; i < 500; i++ {
			s := p.WithCaps(0)
			if strings.IndexByte(s, '#') >= 0 {
				t.Fatalf("a zero mask wrote a marker: %q", s[:ppp.CapsMarkerLen])
			}
		}
	}
}

func TestPPPRequestCapsRoundTrip(t *testing.T) {
	for _, caps := range []uint8{0, ppp.CapReassembly, 0x80, 0xFF} {
		for _, ds := range []int{0, 2} {
			var buf bytes.Buffer
			if err := WritePPPRequest(&buf, ds, 1394, caps); err != nil {
				t.Fatalf("WritePPPRequest() error = %v", err)
			}
			r := bytes.NewReader(requestBody(t, buf.Bytes()))
			gotDS, gotMFS, gotCaps, err := ReadPPPRequest(r)
			if err != nil {
				t.Fatalf("ReadPPPRequest() error = %v", err)
			}
			if gotDS != ds || gotMFS != 1394 || gotCaps != caps {
				t.Errorf("got (%d, %d, %#02x), want (%d, 1394, %#02x)", gotDS, gotMFS, gotCaps, ds, caps)
			}
			if r.Len() != 0 {
				t.Errorf("left %d unread octets, want the padding consumed too", r.Len())
			}
		}
	}
}

func TestPPPResponseCapsRoundTrip(t *testing.T) {
	for _, caps := range []uint8{0, ppp.CapReassembly, 0x80, 0xFF} {
		var buf bytes.Buffer
		if err := WritePPPResponse(&buf, true, "OK", 0, 1239, caps); err != nil {
			t.Fatalf("WritePPPResponse() error = %v", err)
		}
		r := bytes.NewReader(buf.Bytes())
		ok, msg, ds, mtu, gotCaps, err := ReadPPPResponse(r)
		if err != nil {
			t.Fatalf("ReadPPPResponse() error = %v", err)
		}
		if !ok || msg != "OK" || ds != 0 || mtu != 1239 || gotCaps != caps {
			t.Errorf("got (%v, %q, %d, %d, %#02x), want (true, \"OK\", 0, 1239, %#02x)",
				ok, msg, ds, mtu, gotCaps, caps)
		}
		if r.Len() != 0 {
			t.Errorf("left %d unread octets, want the padding consumed too", r.Len())
		}
	}
}

// A peer that does not know the marker writes letters and digits only. Whatever
// those are, they declare nothing.
func TestMessagesWithPlainPaddingDeclareNoCapability(t *testing.T) {
	for i := 0; i < 200; i++ {
		var req bytes.Buffer
		if err := WritePPPRequest(&req, 0, 1394, 0); err != nil {
			t.Fatalf("WritePPPRequest() error = %v", err)
		}
		_, _, caps, err := ReadPPPRequest(bytes.NewReader(requestBody(t, req.Bytes())))
		if err != nil {
			t.Fatalf("ReadPPPRequest() error = %v", err)
		}
		if caps != 0 {
			t.Fatalf("a request without a marker gave mask %#02x", caps)
		}

		var resp bytes.Buffer
		if err := WritePPPResponse(&resp, true, "OK", 0, 1390, 0); err != nil {
			t.Fatalf("WritePPPResponse() error = %v", err)
		}
		_, _, _, _, caps, err = ReadPPPResponse(bytes.NewReader(resp.Bytes()))
		if err != nil {
			t.Fatalf("ReadPPPResponse() error = %v", err)
		}
		if caps != 0 {
			t.Fatalf("a response without a marker gave mask %#02x", caps)
		}
	}
}

// A refusal never declares a capability, whatever the session asked for.
func TestRefusalDeclaresNoCapability(t *testing.T) {
	var resp bytes.Buffer
	if err := WritePPPResponse(&resp, false, "PPP not enabled on server", 0, 0, 0); err != nil {
		t.Fatalf("WritePPPResponse() error = %v", err)
	}
	ok, _, _, _, caps, err := ReadPPPResponse(bytes.NewReader(resp.Bytes()))
	if err != nil {
		t.Fatalf("ReadPPPResponse() error = %v", err)
	}
	if ok || caps != 0 {
		t.Errorf("got ok=%v caps=%#02x, want a refusal with no capability", ok, caps)
	}
}

func TestReadPPPRequestWithShortOrMalformedPadding(t *testing.T) {
	tests := []struct {
		name    string
		padding string
		want    uint8
	}{
		{"no padding", "", 0},
		{"one octet", "#", 0},
		{"two octets", "#0", 0},
		{"exactly the marker", "#01", ppp.CapReassembly},
		{"bad hex", "#0gpadding", 0},
		{"upper-case hex", "#0Apadding", 0},
		{"plain padding", "abcDEF012", 0},
		{"marker and padding", "#01abcDEF012", ppp.CapReassembly},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := bytes.NewReader(requestWithPadding(0, 1394, tt.padding))
			ds, mfs, caps, err := ReadPPPRequest(r)
			if err != nil {
				t.Fatalf("ReadPPPRequest() error = %v", err)
			}
			if ds != 0 || mfs != 1394 || caps != tt.want {
				t.Errorf("got (%d, %d, %#02x), want (0, 1394, %#02x)", ds, mfs, caps, tt.want)
			}
			if r.Len() != 0 {
				t.Errorf("left %d unread octets", r.Len())
			}

			rr := bytes.NewReader(responseWithPadding("OK", 0, 1239, tt.padding))
			ok, msg, rds, mtu, rcaps, err := ReadPPPResponse(rr)
			if err != nil {
				t.Fatalf("ReadPPPResponse() error = %v", err)
			}
			if !ok || msg != "OK" || rds != 0 || mtu != 1239 || rcaps != tt.want {
				t.Errorf("got (%v, %q, %d, %d, %#02x), want caps %#02x", ok, msg, rds, mtu, rcaps, tt.want)
			}
			if rr.Len() != 0 {
				t.Errorf("left %d unread octets", rr.Len())
			}
		})
	}
}

// Padding that ends before its declared length is a truncated message, with or
// without a marker in what did arrive.
func TestReadPPPRequestReportsTruncatedPadding(t *testing.T) {
	for _, have := range []string{"", "#", "#01", "#01abc"} {
		var b []byte
		b = quicvarint.Append(b, 0)
		b = quicvarint.Append(b, 1394)
		b = quicvarint.Append(b, 64)
		b = append(b, have...)
		if _, _, _, err := ReadPPPRequest(bytes.NewReader(b)); err == nil {
			t.Errorf("padding %q of a declared 64 octets was accepted, want an error", have)
		}
	}
}

// A build that does not know the marker must parse every message a present
// build writes, and must be left at the end of the message.
func TestLegacyParsersAcceptMessagesThatDeclareCapabilities(t *testing.T) {
	for _, caps := range []uint8{ppp.CapReassembly, 0xFF} {
		for i := 0; i < 100; i++ {
			var req bytes.Buffer
			if err := WritePPPRequest(&req, 0, 1394, caps); err != nil {
				t.Fatalf("WritePPPRequest() error = %v", err)
			}
			r := bytes.NewReader(requestBody(t, req.Bytes()))
			ds, mfs, err := legacyReadPPPRequest(r)
			if err != nil {
				t.Fatalf("the legacy request parser refused a request with a marker: %v", err)
			}
			if ds != 0 || mfs != 1394 || r.Len() != 0 {
				t.Fatalf("legacy request parser got (%d, %d) with %d octets left", ds, mfs, r.Len())
			}

			var resp bytes.Buffer
			if err := WritePPPResponse(&resp, true, "OK", 0, 1239, caps); err != nil {
				t.Fatalf("WritePPPResponse() error = %v", err)
			}
			rr := bytes.NewReader(resp.Bytes())
			ok, msg, rds, mtu, err := legacyReadPPPResponse(rr)
			if err != nil {
				t.Fatalf("the legacy response parser refused a response with a marker: %v", err)
			}
			if !ok || msg != "OK" || rds != 0 || mtu != 1239 || rr.Len() != 0 {
				t.Fatalf("legacy response parser got (%v, %q, %d, %d) with %d octets left",
					ok, msg, rds, mtu, rr.Len())
			}
		}
	}
}

// The MTU in the response is the measured figure. Declaring a capability must
// not change it.
func TestResponseMTUIsNotChangedByTheCapability(t *testing.T) {
	for _, caps := range []uint8{0, ppp.CapReassembly} {
		var resp bytes.Buffer
		if err := WritePPPResponse(&resp, true, "OK", 0, 1239, caps); err != nil {
			t.Fatalf("WritePPPResponse() error = %v", err)
		}
		_, _, _, mtu, _, err := ReadPPPResponse(bytes.NewReader(resp.Bytes()))
		if err != nil {
			t.Fatalf("ReadPPPResponse() error = %v", err)
		}
		if mtu != 1239 {
			t.Errorf("caps %#02x: mtu = %d, want the measured 1239", caps, mtu)
		}
	}
}
