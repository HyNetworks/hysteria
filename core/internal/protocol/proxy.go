package protocol

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/ppp"

	"github.com/apernet/quic-go/quicvarint"
)

const (
	FrameTypeTCPRequest = 0x401
	FrameTypePPPRequest = 0x402
	FrameTypePPPData    = 0x403

	// Max length values are for preventing DoS attacks

	MaxAddressLength = 2048
	MaxMessageLength = 2048
	MaxPaddingLength = 4096

	MaxPPPDataStreams = 256

	MaxDatagramFrameSize = 65535
	// MaxPPPFrameSize bounds the advertised per-frame ceiling in the PPP handshake.
	MaxPPPFrameSize = 65535
	MaxUDPSize      = 4096

	maxVarInt1 = 63
	maxVarInt2 = 16383
	maxVarInt4 = 1073741823
	maxVarInt8 = 4611686018427387903
)

// TCPRequest format:
// 0x401 (QUIC varint)
// Address length (QUIC varint)
// Address (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

func ReadTCPRequest(r io.Reader) (string, error) {
	bReader := quicvarint.NewReader(r)
	addrLen, err := quicvarint.Read(bReader)
	if err != nil {
		return "", err
	}
	if addrLen == 0 || addrLen > MaxAddressLength {
		return "", errors.ProtocolError{Message: "invalid address length"}
	}
	addrBuf := make([]byte, addrLen)
	_, err = io.ReadFull(r, addrBuf)
	if err != nil {
		return "", err
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return "", err
	}
	if paddingLen > MaxPaddingLength {
		return "", errors.ProtocolError{Message: "invalid padding length"}
	}
	if paddingLen > 0 {
		_, err = io.CopyN(io.Discard, r, int64(paddingLen))
		if err != nil {
			return "", err
		}
	}
	return string(addrBuf), nil
}

func WriteTCPRequest(w io.Writer, addr string) error {
	padding := tcpRequestPadding.String()
	paddingLen := len(padding)
	addrLen := len(addr)
	sz := int(quicvarint.Len(FrameTypeTCPRequest)) +
		int(quicvarint.Len(uint64(addrLen))) + addrLen +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
	buf := make([]byte, sz)
	i := varintPut(buf, FrameTypeTCPRequest)
	i += varintPut(buf[i:], uint64(addrLen))
	i += copy(buf[i:], addr)
	i += varintPut(buf[i:], uint64(paddingLen))
	copy(buf[i:], padding)
	_, err := w.Write(buf)
	return err
}

// TCPResponse format:
// Status (byte, 0=ok, 1=error)
// Message length (QUIC varint)
// Message (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

func ReadTCPResponse(r io.Reader) (bool, string, error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return false, "", err
	}
	bReader := quicvarint.NewReader(r)
	msgLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", err
	}
	if msgLen > MaxMessageLength {
		return false, "", errors.ProtocolError{Message: "invalid message length"}
	}
	var msgBuf []byte
	// No message is fine
	if msgLen > 0 {
		msgBuf = make([]byte, msgLen)
		_, err = io.ReadFull(r, msgBuf)
		if err != nil {
			return false, "", err
		}
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", err
	}
	if paddingLen > MaxPaddingLength {
		return false, "", errors.ProtocolError{Message: "invalid padding length"}
	}
	if paddingLen > 0 {
		_, err = io.CopyN(io.Discard, r, int64(paddingLen))
		if err != nil {
			return false, "", err
		}
	}
	return status[0] == 0, string(msgBuf), nil
}

func WriteTCPResponse(w io.Writer, ok bool, msg string) error {
	padding := tcpResponsePadding.String()
	paddingLen := len(padding)
	msgLen := len(msg)
	sz := 1 + int(quicvarint.Len(uint64(msgLen))) + msgLen +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
	buf := make([]byte, sz)
	if ok {
		buf[0] = 0
	} else {
		buf[0] = 1
	}
	i := varintPut(buf[1:], uint64(msgLen))
	i += copy(buf[1+i:], msg)
	i += varintPut(buf[1+i:], uint64(paddingLen))
	copy(buf[1+i:], padding)
	_, err := w.Write(buf)
	return err
}

// PPPRequest format:
// 0x402 (QUIC varint)
// DataStreams (QUIC varint)
// MaxFrameSize (QUIC varint)
// Padding length (QUIC varint)
// Padding (bytes)
//
// The padding may start with a capability marker: '#' followed by the
// capability mask as two lower-case hexadecimal digits (see ppp.CapsMarker).
// Padding without a marker declares no capability.

// ReadPPPRequest returns the requested data stream count, the largest frame
// the client's transport will carry, and the capability mask the client
// declared. A zero maxFrameSize means the client did not measure one.
//
// The mask is read from the capability marker at the start of the padding. A
// request without a marker gives 0, which is what a client that does not know
// the marker sends: its padding is letters and digits only, and a marker starts
// with '#'. The rest of the padding is discarded unread.
func ReadPPPRequest(r io.Reader) (dataStreams, maxFrameSize int, caps uint8, err error) {
	bReader := quicvarint.NewReader(r)
	ds, err := quicvarint.Read(bReader)
	if err != nil {
		return 0, 0, 0, err
	}
	if ds > MaxPPPDataStreams {
		return 0, 0, 0, errors.ProtocolError{Message: "invalid dataStreams value"}
	}
	mfs, err := quicvarint.Read(bReader)
	if err != nil {
		return 0, 0, 0, err
	}
	if mfs > MaxPPPFrameSize {
		return 0, 0, 0, errors.ProtocolError{Message: "invalid maxFrameSize value"}
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return 0, 0, 0, err
	}
	if paddingLen > MaxPaddingLength {
		return 0, 0, 0, errors.ProtocolError{Message: "invalid padding length"}
	}
	caps, err = readPPPPadding(r, paddingLen)
	if err != nil {
		return 0, 0, 0, err
	}
	return int(ds), int(mfs), caps, nil
}

// readPPPPadding consumes paddingLen octets of padding and returns the
// capability mask declared at their start, or 0 when there is no marker.
func readPPPPadding(r io.Reader, paddingLen uint64) (uint8, error) {
	var head [ppp.CapsMarkerLen]byte
	n := min(paddingLen, uint64(len(head)))
	if _, err := io.ReadFull(r, head[:n]); err != nil {
		return 0, err
	}
	if rest := paddingLen - n; rest > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(rest)); err != nil {
			return 0, err
		}
	}
	return ppp.ParseCapsMarker(head[:n]), nil
}

// WritePPPRequest announces the data stream count and the client's measured
// per-frame transport ceiling, so the server can size the PPP link to the
// smaller of the two directions. Pass 0 if it is unknown.
//
// caps is the capability mask the client declares, for example
// ppp.CapReassembly, and 0 declares none. A non-zero mask is written as a
// capability marker in the first octets of the padding; the padding keeps its
// usual length. A server that does not know the marker discards it with the
// padding and answers without one, so declaring a capability never fails a
// request.
func WritePPPRequest(w io.Writer, dataStreams, maxFrameSize int, caps uint8) error {
	padding := pppRequestPadding.WithCaps(caps)
	paddingLen := len(padding)
	sz := int(quicvarint.Len(FrameTypePPPRequest)) +
		int(quicvarint.Len(uint64(dataStreams))) +
		int(quicvarint.Len(uint64(maxFrameSize))) +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
	buf := make([]byte, sz)
	i := varintPut(buf, FrameTypePPPRequest)
	i += varintPut(buf[i:], uint64(dataStreams))
	i += varintPut(buf[i:], uint64(maxFrameSize))
	i += varintPut(buf[i:], uint64(paddingLen))
	copy(buf[i:], padding)
	_, err := w.Write(buf)
	return err
}

// PPPResponse format:
// Status (byte, 0=ok, 1=error)
// Message length (QUIC varint)
// Message (bytes)
// DataStreams (QUIC varint)
// MTU (QUIC varint)
// Padding length (QUIC varint)
// Padding (bytes)
//
// The padding may start with a capability marker, exactly as in PPPRequest.

// ReadPPPResponse returns the server's answer: whether it accepted the session,
// its message, the data stream count, the PPP MTU the server settled on, or 0
// if it did not pick one, and the capability mask the server declared.
//
// The mask is read from the capability marker at the start of the padding. A
// response without a marker gives 0, which is what a server that does not know
// the marker sends. The rest of the padding is discarded unread.
func ReadPPPResponse(r io.Reader) (ok bool, msg string, dataStreams, mtu int, caps uint8, err error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return false, "", 0, 0, 0, err
	}
	bReader := quicvarint.NewReader(r)
	msgLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, 0, err
	}
	if msgLen > MaxMessageLength {
		return false, "", 0, 0, 0, errors.ProtocolError{Message: "invalid message length"}
	}
	var msgBuf []byte
	if msgLen > 0 {
		msgBuf = make([]byte, msgLen)
		if _, err = io.ReadFull(r, msgBuf); err != nil {
			return false, "", 0, 0, 0, err
		}
	}
	ds, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, 0, err
	}
	if ds > MaxPPPDataStreams {
		return false, "", 0, 0, 0, errors.ProtocolError{Message: "invalid dataStreams value"}
	}
	rawMTU, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, 0, err
	}
	if rawMTU > MaxPPPFrameSize {
		return false, "", 0, 0, 0, errors.ProtocolError{Message: "invalid mtu value"}
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", 0, 0, 0, err
	}
	if paddingLen > MaxPaddingLength {
		return false, "", 0, 0, 0, errors.ProtocolError{Message: "invalid padding length"}
	}
	caps, err = readPPPPadding(r, paddingLen)
	if err != nil {
		return false, "", 0, 0, 0, err
	}
	return status[0] == 0, string(msgBuf), int(ds), int(rawMTU), caps, nil
}

// WritePPPResponse reports the negotiated PPP MTU back to the client so it
// can be logged and surfaced; pass 0 when none was computed. The MTU is the
// measured figure: what one frame carries on this path.
//
// caps is the capability mask the server declares, for example
// ppp.CapReassembly, and 0 declares none, which is what every refusal sends. A
// non-zero mask is written as a capability marker in the first octets of the
// padding; the padding keeps its usual length. A client that does not know the
// marker discards it with the padding.
func WritePPPResponse(w io.Writer, ok bool, msg string, dataStreams, mtu int, caps uint8) error {
	padding := pppResponsePadding.WithCaps(caps)
	paddingLen := len(padding)
	msgLen := len(msg)
	sz := 1 + int(quicvarint.Len(uint64(msgLen))) + msgLen +
		int(quicvarint.Len(uint64(dataStreams))) +
		int(quicvarint.Len(uint64(mtu))) +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
	buf := make([]byte, sz)
	if ok {
		buf[0] = 0
	} else {
		buf[0] = 1
	}
	i := varintPut(buf[1:], uint64(msgLen))
	i += copy(buf[1+i:], msg)
	i += varintPut(buf[1+i:], uint64(dataStreams))
	i += varintPut(buf[1+i:], uint64(mtu))
	i += varintPut(buf[1+i:], uint64(paddingLen))
	copy(buf[1+i:], padding)
	_, err := w.Write(buf)
	return err
}

// UDPMessage format:
// Session ID (uint32 BE)
// Packet ID (uint16 BE)
// Fragment ID (uint8)
// Fragment count (uint8)
// Address length (QUIC varint)
// Address (bytes)
// Data...

type UDPMessage struct {
	SessionID uint32 // 4
	PacketID  uint16 // 2
	FragID    uint8  // 1
	FragCount uint8  // 1
	Addr      string // varint + bytes
	Data      []byte
}

func (m *UDPMessage) HeaderSize() int {
	lAddr := len(m.Addr)
	return 4 + 2 + 1 + 1 + int(quicvarint.Len(uint64(lAddr))) + lAddr
}

func (m *UDPMessage) Size() int {
	return m.HeaderSize() + len(m.Data)
}

func (m *UDPMessage) Serialize(buf []byte) int {
	// Make sure the buffer is big enough
	if len(buf) < m.Size() {
		return -1
	}
	binary.BigEndian.PutUint32(buf, m.SessionID)
	binary.BigEndian.PutUint16(buf[4:], m.PacketID)
	buf[6] = m.FragID
	buf[7] = m.FragCount
	i := varintPut(buf[8:], uint64(len(m.Addr)))
	i += copy(buf[8+i:], m.Addr)
	i += copy(buf[8+i:], m.Data)
	return 8 + i
}

func ParseUDPMessage(msg []byte) (*UDPMessage, error) {
	return ParseUDPMessageReuseAddr(msg, "")
}

// ParseUDPMessageReuseAddr is like ParseUDPMessage, but uses lastAddr as the
// address when the two are equal, instead of allocating a new string.
func ParseUDPMessageReuseAddr(msg []byte, lastAddr string) (*UDPMessage, error) {
	if len(msg) < 8 {
		return nil, io.ErrUnexpectedEOF
	}
	lAddr, n, err := quicvarint.Parse(msg[8:])
	if err != nil {
		return nil, err
	}
	if lAddr == 0 || lAddr > MaxMessageLength {
		return nil, errors.ProtocolError{Message: "invalid address length"}
	}
	bs := msg[8+n:]
	if len(bs) <= int(lAddr) {
		// We use <= instead of < here as we expect at least one byte of data after the address
		return nil, errors.ProtocolError{Message: "invalid message length"}
	}
	m := &UDPMessage{
		SessionID: binary.BigEndian.Uint32(msg),
		PacketID:  binary.BigEndian.Uint16(msg[4:]),
		FragID:    msg[6],
		FragCount: msg[7],
		Data:      bs[lAddr:],
	}
	if string(bs[:lAddr]) == lastAddr {
		m.Addr = lastAddr
	} else {
		m.Addr = string(bs[:lAddr])
	}
	return m, nil
}

// varintPut is like quicvarint.Append, but instead of appending to a slice,
// it writes to a fixed-size buffer. Returns the number of bytes written.
func varintPut(b []byte, i uint64) int {
	if i <= maxVarInt1 {
		b[0] = uint8(i)
		return 1
	}
	if i <= maxVarInt2 {
		b[0] = uint8(i>>8) | 0x40
		b[1] = uint8(i)
		return 2
	}
	if i <= maxVarInt4 {
		b[0] = uint8(i>>24) | 0x80
		b[1] = uint8(i >> 16)
		b[2] = uint8(i >> 8)
		b[3] = uint8(i)
		return 4
	}
	if i <= maxVarInt8 {
		b[0] = uint8(i>>56) | 0xc0
		b[1] = uint8(i >> 48)
		b[2] = uint8(i >> 40)
		b[3] = uint8(i >> 32)
		b[4] = uint8(i >> 24)
		b[5] = uint8(i >> 16)
		b[6] = uint8(i >> 8)
		b[7] = uint8(i)
		return 8
	}
	panic(fmt.Sprintf("%#x doesn't fit into 62 bits", i))
}
