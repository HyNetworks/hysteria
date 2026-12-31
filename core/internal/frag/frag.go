package frag

import (
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func FragUDPMessage(m *protocol.UDPMessage, maxSize int) []protocol.UDPMessage {
	if m.Size() <= maxSize {
		return []protocol.UDPMessage{*m}
	}
	fullPayload := m.Data
	maxPayloadSize := maxSize - m.HeaderSize()
	if maxPayloadSize <= 0 {
		return nil
	}
	// UDPMessage.FragCount is a uint8 on the wire, so a message cannot be
	// split into more than 255 fragments. Compute the count with an int first
	// to avoid uint8 overflow producing a short (or empty) slice.
	fragCount := (len(fullPayload) + maxPayloadSize - 1) / maxPayloadSize // round up
	if fragCount > 255 {
		return nil
	}
	off := 0
	fragID := uint8(0)
	frags := make([]protocol.UDPMessage, fragCount)
	for off < len(fullPayload) {
		payloadSize := len(fullPayload) - off
		if payloadSize > maxPayloadSize {
			payloadSize = maxPayloadSize
		}
		frag := *m
		frag.FragID = fragID
		frag.FragCount = uint8(fragCount)
		frag.Data = fullPayload[off : off+payloadSize]
		frags[fragID] = frag
		off += payloadSize
		fragID++
	}
	return frags
}

// maxPartialMessages is how many of the most recent fragmented messages
// a Defragger keeps while waiting for the rest of their fragments.
const maxPartialMessages = 16

// partialMessage is a message that has not received all of its fragments yet.
type partialMessage struct {
	pktID uint16
	frags []*protocol.UDPMessage
	count uint8
	size  int // data size
}

// Defragger handles the defragmentation of UDP messages.
// QUIC datagrams can arrive out of order, so fragments of different messages
// may be interleaved. A message is discarded if it's still incomplete after
// maxPartialMessages newer fragmented messages have arrived.
type Defragger struct {
	partials [maxPartialMessages]partialMessage // ring buffer
	next     int                                // where the next new message goes
}

func (d *Defragger) Feed(m *protocol.UDPMessage) *protocol.UDPMessage {
	if m.FragCount <= 1 {
		return m
	}
	if m.FragID >= m.FragCount {
		// wtf is this?
		return nil
	}
	p := d.find(m)
	if p == nil {
		p = &d.partials[d.next]
		d.next = (d.next + 1) % maxPartialMessages
		p.reset(m)
		return nil
	}
	if p.frags[m.FragID] != nil {
		// QUIC never delivers a datagram twice, so this is
		// a new message that happens to have the same packet ID
		p.reset(m)
		return nil
	}
	p.frags[m.FragID] = m
	p.count++
	p.size += len(m.Data)
	if int(p.count) < len(p.frags) {
		return nil
	}
	// all fragments received, assemble
	data := make([]byte, p.size)
	off := 0
	for _, frag := range p.frags {
		off += copy(data[off:], frag.Data)
	}
	*p = partialMessage{}
	m.Data = data
	m.FragID = 0
	m.FragCount = 1
	return m
}

// find returns the partial message that m is a fragment of, or nil if there is none.
func (d *Defragger) find(m *protocol.UDPMessage) *partialMessage {
	for i := range d.partials {
		p := &d.partials[i]
		if p.pktID == m.PacketID && len(p.frags) == int(m.FragCount) {
			return p
		}
	}
	return nil
}

// reset discards the current state and starts over with m as the first fragment received.
func (p *partialMessage) reset(m *protocol.UDPMessage) {
	p.pktID = m.PacketID
	p.frags = make([]*protocol.UDPMessage, m.FragCount)
	p.frags[m.FragID] = m
	p.count = 1
	p.size = len(m.Data)
}
