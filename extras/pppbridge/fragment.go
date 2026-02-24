package pppbridge

import (
	"encoding/binary"
	"time"
)

// Carrying a PPP frame that is larger than one datagram.
//
// In datagram mode a PPP frame is one QUIC datagram, and a frame above the
// datagram budget cannot be sent. When the peer has declared that it
// reassembles, the relay sends such a frame as two to four fragment frames
// instead, and the peer relay joins them again before its endpoint sees
// anything. The endpoint at each end handles whole frames only, and the frame
// that comes out is byte for byte the frame that went in: it is cut at
// arbitrary offsets and never read.
//
// A fragment frame is a private frame of the bridge, in the same protocol
// number as the MTU probe:
//
//	FF 03 | 40 01 | kind = 2 | id (2 octets, big endian) | index | count | payload
//
// id names the frame that was split: it is the same in every part of one frame
// and one higher, modulo 65536, for the next frame split in that direction.
// count is the number of parts, 2 to 4, and index runs from 0 to count - 1.
// payload is at least one octet, and the payloads in index order are the frame.
//
// The header is as long as the probe header. A relay that does not know kind 2
// therefore still recognises every fragment as a private frame and drops it; it
// never hands one to pppd or to an LNS.
const (
	// pppFragment is the kind octet of a fragment frame, beside mtuProbeRequest
	// and mtuProbeReply.
	pppFragment uint8 = 2

	// fragment header: FF 03 <proto:2> <kind:1> <id:2> <index:1> <count:1>
	fragHeaderLen = 4 + 1 + 2 + 1 + 1

	minFragments = 2
	// maxFragments bounds the parts of one frame, and with it what a receiver
	// has to hold for a frame that never completes.
	maxFragments = 4

	// reassemblySlots is how many incomplete frames a receiver holds at once.
	// A sender sends every part of one frame before it starts the next frame,
	// so more than one frame is incomplete only when datagrams are reordered or
	// lost.
	reassemblySlots = 4

	// reassemblyTimeout is how long an incomplete frame is held. A datagram is
	// never retransmitted, so a part that has not arrived after a few round
	// trips will not arrive.
	reassemblyTimeout = 2 * time.Second

	// reassemblyWindow is how many later frames may take a slot before the
	// parts held for an id stop being joined to a part with that id. It is half
	// of the id space: a sender numbers its frames in order, so a part that
	// arrives this many frames after its id was first seen is taken as a part
	// of the next frame with that id.
	reassemblyWindow = 1 << 15

	// maxFragmentedFrame is the longest frame that is split or reassembled: the
	// largest PPP MTU and the PPP header. No endpoint accepts a longer frame, so
	// a sender does not split one and a receiver does not build one.
	maxFragmentedFrame = maxPPPMTU + PPPHeaderLen
)

// splitFrame cuts frame into fragment frames that each fit budget, the largest
// frame the transport accepts at present. It reports false, and returns nothing
// to send, when the frame cannot be carried this way: the budget leaves no room
// for payload, the frame is longer than maxFragmentedFrame, or it needs more
// than maxFragments parts. A frame that fits the budget in one part is refused
// too, because it needs no split.
//
// The parts are of near-equal length, not one full part and a remainder. Every
// interior cut is then moved by a random offset that keeps each part inside the
// budget and at least one octet long, so that the sizes of the two datagrams of
// a split packet are not a constant pair. intn supplies the offsets and has the
// contract of math/rand.Intn: a value in [0, n) for n > 0.
//
// The parts are new slices; frame is only read.
func splitFrame(frame []byte, id uint16, budget int, intn func(n int) int) ([][]byte, bool) {
	chunk := budget - fragHeaderLen
	if chunk < 1 || len(frame) > maxFragmentedFrame {
		return nil, false
	}
	count := (len(frame) + chunk - 1) / chunk
	if count < minFragments || count > maxFragments {
		return nil, false
	}

	base := len(frame) / count
	extra := len(frame) % count
	largest := base
	if extra > 0 {
		largest++
	}
	jitter := min(base/8, (chunk-largest)/2)

	parts := make([][]byte, 0, count)
	start, even := 0, 0
	for index := 0; index < count; index++ {
		even += base
		if index < extra {
			even++
		}
		end := even
		if index < count-1 && jitter > 0 {
			end += intn(2*jitter+1) - jitter
		}
		part := make([]byte, fragHeaderLen+end-start)
		part[0] = 0xFF
		part[1] = 0x03
		binary.BigEndian.PutUint16(part[2:4], pppProtoMTUProbe)
		part[4] = pppFragment
		binary.BigEndian.PutUint16(part[5:7], id)
		part[7] = uint8(index)
		part[8] = uint8(count)
		copy(part[fragHeaderLen:], frame[start:end])
		parts = append(parts, part)
		start = end
	}
	return parts, true
}

// fragmentOutcome says what the reassembler did with one fragment frame.
type fragmentOutcome uint8

const (
	// fragmentHeld: the part was stored and its frame is not complete yet.
	fragmentHeld fragmentOutcome = iota
	// fragmentComplete: the part completed its frame, which was returned.
	fragmentComplete
	// fragmentMalformed: not a fragment frame, no payload, or a count or index
	// outside the format.
	fragmentMalformed
	// fragmentCountMismatch: the part names a frame that is held with another
	// count. Both the held parts and this one were discarded.
	fragmentCountMismatch
	// fragmentTooLong: the parts of the frame add up to more than
	// maxFragmentedFrame. The frame was discarded.
	fragmentTooLong
	// fragmentPrivate: the completed frame is itself a private frame of the
	// bridge, which must not reach an endpoint. It was discarded.
	fragmentPrivate
)

func (o fragmentOutcome) String() string {
	switch o {
	case fragmentHeld:
		return "held"
	case fragmentComplete:
		return "complete"
	case fragmentMalformed:
		return "malformed fragment"
	case fragmentCountMismatch:
		return "part count changed"
	case fragmentTooLong:
		return "frame too long"
	case fragmentPrivate:
		return "private frame"
	default:
		return "unknown"
	}
}

// fragmentSlot holds the parts received so far of one split frame.
type fragmentSlot struct {
	inUse bool
	id    uint16
	count uint8
	// have has bit i set when part i is held.
	have uint8
	// size is the total payload held.
	size int
	// first is when the first part of this frame arrived.
	first time.Time
	// serial is the value of reassembler.opened when this frame took the slot.
	serial uint64
	parts  [maxFragments][]byte
}

func (s *fragmentSlot) release() { *s = fragmentSlot{} }

// reassembler joins fragment frames back into the frames they were cut from.
//
// It holds at most reassemblySlots incomplete frames of at most
// maxFragmentedFrame octets each, whatever a peer sends, and it holds nothing
// for longer than reassemblyTimeout past the next arrival. It has no goroutine,
// no timer and no lock: age is checked when a fragment arrives, and the only
// caller is the relay's transport-to-endpoint pump.
type reassembler struct {
	slots [reassemblySlots]fragmentSlot

	// opened counts the frames that took a slot. The difference between it and
	// the serial of a slot is how many frames took a slot after that one. The
	// subtraction is modulo 2^64 and stays exact when the counter wraps: no
	// slot is older than reassemblyTimeout when it is looked up, which is far
	// too short for 2^64 frames.
	opened uint64

	// dropped counts what was given up: every incomplete frame that aged out,
	// was evicted for a newer one, changed its count or was replaced by a later
	// frame with its id, every completed frame that was refused, and every
	// malformed fragment.
	dropped uint64
}

// feed takes one fragment frame as it arrived and returns the whole frame when
// this part completes it. For every other outcome the frame returned is nil.
//
// The payload is copied, so the caller keeps ownership of frame. now is the
// arrival time; incomplete frames older than reassemblyTimeout are discarded
// before the part is looked at.
//
// An id comes round again after 65536 split frames, so the parts held for an id
// can be of an earlier frame than the part that arrives. Two signs show it. The
// index of the part is already held: the transport delivers no datagram twice.
// Or reassemblyWindow or more frames took a slot after the held one did: a
// part that late is taken as a part of the next frame with that id, whatever
// its index. In both cases the held parts are discarded and counted, and this
// part is held as the first of the later frame.
//
// The parts of two frames are therefore joined only when neither sign is there:
// the later frame brings first an index that is not held, and more than half of
// the frames between the two left no part here, all inside reassemblyTimeout.
func (a *reassembler) feed(frame []byte, now time.Time) ([]byte, fragmentOutcome) {
	kind, _, private := parseMTUProbe(frame)
	if !private || kind != pppFragment || len(frame) <= fragHeaderLen {
		a.dropped++
		return nil, fragmentMalformed
	}
	id := binary.BigEndian.Uint16(frame[5:7])
	index, count := frame[7], frame[8]
	if count < minFragments || count > maxFragments || index >= count {
		a.dropped++
		return nil, fragmentMalformed
	}
	payload := frame[fragHeaderLen:]

	a.expire(now)

	slot := a.find(id)
	if slot != nil && a.opened-slot.serial >= reassemblyWindow {
		slot.release()
		a.dropped++
		slot = nil
	}
	if slot != nil && slot.count != count {
		slot.release()
		a.dropped++
		return nil, fragmentCountMismatch
	}
	if slot == nil {
		slot = a.claim()
		a.open(slot, id, count, now)
	}

	bit := uint8(1) << index
	if slot.have&bit != 0 {
		a.open(slot, id, count, now)
		a.dropped++
	}
	if slot.size+len(payload) > maxFragmentedFrame {
		slot.release()
		a.dropped++
		return nil, fragmentTooLong
	}
	slot.parts[index] = append([]byte(nil), payload...)
	slot.have |= bit
	slot.size += len(payload)
	if slot.have != uint8(1)<<count-1 {
		return nil, fragmentHeld
	}

	whole := make([]byte, 0, slot.size)
	for i := uint8(0); i < count; i++ {
		whole = append(whole, slot.parts[i]...)
	}
	slot.release()
	if _, _, private := parseMTUProbe(whole); private {
		a.dropped++
		return nil, fragmentPrivate
	}
	return whole, fragmentComplete
}

// expire discards every incomplete frame whose first part is older than
// reassemblyTimeout.
func (a *reassembler) expire(now time.Time) {
	for i := range a.slots {
		slot := &a.slots[i]
		if slot.inUse && now.Sub(slot.first) > reassemblyTimeout {
			slot.release()
			a.dropped++
		}
	}
}

// find returns the slot that holds parts of frame id, or nil.
func (a *reassembler) find(id uint16) *fragmentSlot {
	for i := range a.slots {
		if a.slots[i].inUse && a.slots[i].id == id {
			return &a.slots[i]
		}
	}
	return nil
}

// claim returns an empty slot. When every slot is in use the oldest incomplete
// frame is discarded to make one: a newer frame is the one whose remaining
// parts are still likely to arrive.
func (a *reassembler) claim() *fragmentSlot {
	oldest := &a.slots[0]
	for i := range a.slots {
		slot := &a.slots[i]
		if !slot.inUse {
			return slot
		}
		if slot.first.Before(oldest.first) {
			oldest = slot
		}
	}
	oldest.release()
	a.dropped++
	return oldest
}

// open gives slot to a frame whose first part arrives at now, in the place of
// whatever the slot held, and counts the frame in opened.
func (a *reassembler) open(slot *fragmentSlot, id uint16, count uint8, now time.Time) {
	a.opened++
	*slot = fragmentSlot{inUse: true, id: id, count: count, first: now, serial: a.opened}
}

// pending reports how many incomplete frames are held.
func (a *reassembler) pending() int {
	n := 0
	for i := range a.slots {
		if a.slots[i].inUse {
			n++
		}
	}
	return n
}
