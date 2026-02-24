package pppbridge

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// centreSplit is a split source that moves no cut: for the 2j+1 values a cut
// can take it returns j, the middle one.
func centreSplit(n int) int { return n / 2 }

// lowSplit and highSplit move every cut as far as it may go in each direction.
func lowSplit(int) int    { return 0 }
func highSplit(n int) int { return n - 1 }

// patternFrame returns a frame of n octets in which no two neighbouring octets
// are equal and the content depends on the position, so a part that is lost,
// repeated or put in the wrong place changes the result.
func patternFrame(n int) []byte {
	f := make([]byte, n)
	for i := range f {
		f[i] = byte(i*31 + i/251 + 7)
	}
	return f
}

// legacyParseMTUProbe is the private-frame parser of a relay that knows the two
// probe kinds only.
func legacyParseMTUProbe(raw []byte) (kind uint8, seq uint32, ok bool) {
	if len(raw) < 9 {
		return 0, 0, false
	}
	if raw[0] != 0xFF || raw[1] != 0x03 {
		return 0, 0, false
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 0x4001 {
		return 0, 0, false
	}
	return raw[4], binary.BigEndian.Uint32(raw[5:9]), true
}

// legacyReceiveForwards is the decision the receive pump of such a relay makes
// for one frame: it reports whether the frame goes on to the endpoint. A private
// frame of a kind it does not know is consumed like the two it knows.
func legacyReceiveForwards(frame []byte) bool {
	if kind, _, ok := legacyParseMTUProbe(frame); ok {
		switch kind {
		case 0:
		case 1:
		}
		return false
	}
	return true
}

func feedAll(t *testing.T, a *reassembler, parts [][]byte, now time.Time) []byte {
	t.Helper()
	var whole []byte
	for i, part := range parts {
		got, outcome := a.feed(part, now)
		if i < len(parts)-1 {
			require.Equal(t, fragmentHeld, outcome, "part %d of %d", i, len(parts))
			require.Nil(t, got)
			continue
		}
		require.Equal(t, fragmentComplete, outcome, "the last part must complete the frame")
		whole = got
	}
	return whole
}

// fragmentOf builds one fragment frame from its fields.
func fragmentOf(id uint16, index, count uint8, payload []byte) []byte {
	f := make([]byte, fragHeaderLen+len(payload))
	f[0], f[1] = 0xFF, 0x03
	binary.BigEndian.PutUint16(f[2:4], pppProtoMTUProbe)
	f[4] = pppFragment
	binary.BigEndian.PutUint16(f[5:7], id)
	f[7] = index
	f[8] = count
	copy(f[fragHeaderLen:], payload)
	return f
}

// passFrames passes n whole frames of two parts through a, with ids that count
// up from first. Each of them takes a slot and gives it back, so the count of
// frames that took a slot goes up by n and nothing more is held than before.
func passFrames(t *testing.T, a *reassembler, first uint16, n int, now time.Time) {
	t.Helper()
	for i := range n {
		id := first + uint16(i)
		_, outcome := a.feed(fragmentOf(id, 0, 2, []byte{0x00}), now)
		require.Equal(t, fragmentHeld, outcome, "frame %d of %d", i, n)
		whole, outcome := a.feed(fragmentOf(id, 1, 2, []byte{0x21}), now)
		require.Equal(t, fragmentComplete, outcome, "frame %d of %d", i, n)
		require.Equal(t, []byte{0x00, 0x21}, whole)
	}
}

func TestFragmentHeaderIsAsLongAsTheProbeHeader(t *testing.T) {
	assert.Equal(t, mtuProbeHeaderLen, fragHeaderLen,
		"a relay that knows only probes recognises a private frame by this length")
	assert.Equal(t, maxPPPMTU+PPPHeaderLen, maxFragmentedFrame)
}

func TestSplitThenReassembleReturnsTheIdenticalFrame(t *testing.T) {
	budgets := []int{fragHeaderLen + 1, fragHeaderLen + 2, 64, 300, 600, 1243, 1300, 1452}
	sources := map[string]func(int) int{"centre": centreSplit, "low": lowSplit, "high": highSplit}
	now := time.Unix(1000, 0)

	for name, source := range sources {
		for _, budget := range budgets {
			var a reassembler
			split := 0
			for length := 1; length <= maxFragmentedFrame; length++ {
				frame := patternFrame(length)
				id := uint16(length)
				parts, ok := splitFrame(frame, id, budget, source)
				chunk := budget - fragHeaderLen
				wantParts := (length + chunk - 1) / chunk
				if wantParts < minFragments || wantParts > maxFragments {
					require.False(t, ok, "%s budget %d length %d needs %d parts and must be refused",
						name, budget, length, wantParts)
					require.Nil(t, parts)
					continue
				}
				require.True(t, ok, "%s budget %d length %d", name, budget, length)
				require.Len(t, parts, wantParts)
				split++

				total := 0
				for index, part := range parts {
					require.LessOrEqual(t, len(part), budget, "part %d exceeds the budget", index)
					require.Greater(t, len(part), fragHeaderLen, "part %d carries no payload", index)
					require.Equal(t, []byte{0xFF, 0x03, 0x40, 0x01, pppFragment}, part[:5])
					require.Equal(t, id, binary.BigEndian.Uint16(part[5:7]))
					require.Equal(t, uint8(index), part[7])
					require.Equal(t, uint8(wantParts), part[8])
					total += len(part) - fragHeaderLen
				}
				require.Equal(t, length, total)

				whole := feedAll(t, &a, parts, now)
				require.True(t, bytes.Equal(frame, whole),
					"%s budget %d length %d: the frame changed", name, budget, length)
				require.Zero(t, a.pending())
			}
			require.Zero(t, a.dropped, "%s budget %d", name, budget)
			if budget >= 600 {
				require.NotZero(t, split, "budget %d split nothing", budget)
			}
		}
	}
}

func TestSplitFrameRefusals(t *testing.T) {
	frame := patternFrame(1290)

	_, ok := splitFrame(frame, 1, fragHeaderLen, centreSplit)
	assert.False(t, ok, "a budget with no room for payload")

	_, ok = splitFrame(frame, 1, 0, centreSplit)
	assert.False(t, ok, "a transport that reports no budget")

	_, ok = splitFrame(frame, 1, 300, centreSplit)
	assert.False(t, ok, "1290 octets in parts of 291 is five parts")

	_, ok = splitFrame(patternFrame(maxFragmentedFrame+1), 1, 1243, centreSplit)
	assert.False(t, ok, "a frame longer than any endpoint accepts")

	_, ok = splitFrame(patternFrame(1234), 1, 1243, centreSplit)
	assert.False(t, ok, "a frame that fits one part needs no split")

	_, ok = splitFrame(nil, 1, 1243, centreSplit)
	assert.False(t, ok, "an empty frame")

	parts, ok := splitFrame(patternFrame(maxFragmentedFrame), 1, 1243, centreSplit)
	assert.True(t, ok, "the longest frame an endpoint accepts")
	assert.Len(t, parts, 2)
}

// The frame that keeps IPv6 on the smallest path is 1280 octets of packet, the
// Multilink header and the PPP header. On the smallest budget a working path
// reports it must go out as two parts of similar size.
func TestSplitOfTheSmallestIPv6FrameIsBalanced(t *testing.T) {
	const budget = 1243
	frame := patternFrame(ipv6MinMTU + MLPPPOverhead + PPPHeaderLen)

	for name, source := range map[string]func(int) int{"centre": centreSplit, "low": lowSplit, "high": highSplit} {
		parts, ok := splitFrame(frame, 7, budget, source)
		require.True(t, ok, name)
		require.Len(t, parts, 2, name)
		for _, part := range parts {
			payload := len(part) - fragHeaderLen
			assert.GreaterOrEqual(t, payload, len(frame)/2-len(frame)/16, "%s: a part is far below half", name)
			assert.LessOrEqual(t, payload, len(frame)/2+len(frame)/16+1, "%s: a part is far above half", name)
		}
	}

	low, _ := splitFrame(frame, 7, budget, lowSplit)
	high, _ := splitFrame(frame, 7, budget, highSplit)
	assert.NotEqual(t, len(low[0]), len(high[0]), "the cut does not move with the source")
}

func TestEveryFragmentIsDroppedByARelayThatKnowsOnlyProbes(t *testing.T) {
	for _, budget := range []int{fragHeaderLen + 1, 64, 600, 1243, 1452} {
		for length := 1; length <= maxFragmentedFrame; length += 7 {
			parts, ok := splitFrame(patternFrame(length), uint16(length), budget, highSplit)
			if !ok {
				continue
			}
			for index, part := range parts {
				require.False(t, legacyReceiveForwards(part),
					"budget %d length %d part %d would reach the endpoint", budget, length, index)
			}
		}
	}
	assert.True(t, legacyReceiveForwards(buildPPPFrame(0x0021, patternFrame(100))),
		"the legacy decision must still forward an ordinary frame")
}

func TestReassemblerAcceptsPartsInAnyOrder(t *testing.T) {
	frame := patternFrame(3000 / 2)
	parts, ok := splitFrame(frame, 9, 400, centreSplit)
	require.True(t, ok)
	require.Len(t, parts, 4)

	orders := [][]int{{3, 2, 1, 0}, {1, 0, 3, 2}, {2, 0, 3, 1}, {0, 3, 1, 2}}
	now := time.Unix(1000, 0)
	for _, order := range orders {
		var a reassembler
		var whole []byte
		for step, index := range order {
			got, outcome := a.feed(parts[index], now)
			if step < len(order)-1 {
				require.Equal(t, fragmentHeld, outcome)
				continue
			}
			require.Equal(t, fragmentComplete, outcome)
			whole = got
		}
		assert.True(t, bytes.Equal(frame, whole), "order %v changed the frame", order)
		assert.Zero(t, a.dropped)
	}
}

// The transport delivers no datagram twice, so a part with an index that is
// already held for its id is the start of a later frame whose id came round.
// The held part is given up and the later frame is built from its own parts.
// TestReassemblerStartsANewFrameWhenTheIDCameRound has the later frame whose
// first part brings an index that is not held.
func TestReassemblerStartsANewFrameOnARepeatedIndex(t *testing.T) {
	const id = 3
	earlier := patternFrame(1290)
	later := patternFrame(1300)
	earlierParts, ok := splitFrame(earlier, id, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, earlierParts, 2)
	laterParts, ok := splitFrame(later, id, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, laterParts, 2)
	start := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(earlierParts[0], start)
	require.Equal(t, fragmentHeld, outcome)

	got, outcome := a.feed(laterParts[0], start.Add(time.Second))
	require.Equal(t, fragmentHeld, outcome, "the repeated index is held as the first part of the later frame")
	require.Nil(t, got)
	require.Equal(t, 1, a.pending(), "the later frame takes the place of the earlier one")
	require.Equal(t, uint64(1), a.dropped, "the earlier frame is counted as given up")

	whole, outcome := a.feed(laterParts[1], start.Add(time.Second))
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(later, whole), "the result must be the later frame and nothing of the earlier one")
	assert.Zero(t, a.pending())
	assert.Equal(t, uint64(1), a.dropped)
}

// The later frame gets a full reassemblyTimeout of its own: its age is counted
// from its first part and not from the first part of the frame it replaced.
func TestReassemblerAgesAReplacingFrameFromItsOwnFirstPart(t *testing.T) {
	const id = 3
	later := patternFrame(1300)
	earlierParts, ok := splitFrame(patternFrame(1290), id, 1243, centreSplit)
	require.True(t, ok)
	laterParts, ok := splitFrame(later, id, 1243, centreSplit)
	require.True(t, ok)
	start := time.Unix(1000, 0)
	replaced := start.Add(reassemblyTimeout - time.Millisecond)

	var a reassembler
	_, outcome := a.feed(earlierParts[0], start)
	require.Equal(t, fragmentHeld, outcome)
	_, outcome = a.feed(laterParts[0], replaced)
	require.Equal(t, fragmentHeld, outcome)

	whole, outcome := a.feed(laterParts[1], replaced.Add(reassemblyTimeout))
	require.Equal(t, fragmentComplete, outcome,
		"a frame exactly at the age limit, counted from its own first part, is still held")
	assert.True(t, bytes.Equal(later, whole))
	assert.Equal(t, uint64(1), a.dropped)
}

// A repeated index in a frame of more than two parts discards every part held
// for the earlier frame, not only the one with the same index.
func TestReassemblerDiscardsEveryHeldPartOnARepeatedIndex(t *testing.T) {
	const id = 9
	earlierParts, ok := splitFrame(patternFrame(1500), id, 400, centreSplit)
	require.True(t, ok)
	require.Len(t, earlierParts, 4)
	later := patternFrame(1490)
	laterParts, ok := splitFrame(later, id, 400, centreSplit)
	require.True(t, ok)
	require.Len(t, laterParts, 4)
	now := time.Unix(1000, 0)

	var a reassembler
	for _, index := range []int{0, 1, 3} {
		_, outcome := a.feed(earlierParts[index], now)
		require.Equal(t, fragmentHeld, outcome)
	}
	_, outcome := a.feed(laterParts[1], now)
	require.Equal(t, fragmentHeld, outcome)
	require.Equal(t, uint64(1), a.dropped)

	for _, index := range []int{0, 3} {
		got, outcome := a.feed(laterParts[index], now)
		require.Equal(t, fragmentHeld, outcome, "part %d of the earlier frame must not count for the later one", index)
		require.Nil(t, got)
	}
	whole, outcome := a.feed(laterParts[2], now)
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(later, whole))
	assert.Equal(t, uint64(1), a.dropped)
}

// A part with an index that is not held does not show by itself that its id
// came round. The frames that took a slot between the two show it: after
// reassemblyWindow of them the held part is given up, and the later frame is
// built from its own parts.
func TestReassemblerStartsANewFrameWhenTheIDCameRound(t *testing.T) {
	const id = 3
	later := patternFrame(1300)
	earlierParts, ok := splitFrame(patternFrame(1290), id, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, earlierParts, 2)
	laterParts, ok := splitFrame(later, id, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, laterParts, 2)
	now := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(earlierParts[1], now)
	require.Equal(t, fragmentHeld, outcome)
	passFrames(t, &a, id+1, reassemblyWindow, now)
	require.Equal(t, 1, a.pending(), "the part of the earlier frame is still held")
	require.Zero(t, a.dropped)

	got, outcome := a.feed(laterParts[0], now)
	require.Equal(t, fragmentHeld, outcome, "a part of the later frame must not complete the earlier one")
	require.Nil(t, got)
	require.Equal(t, 1, a.pending(), "the later frame takes the place of the earlier one")
	require.Equal(t, uint64(1), a.dropped, "the earlier frame is counted as given up")

	whole, outcome := a.feed(laterParts[1], now)
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(later, whole), "the result must be the later frame and nothing of the earlier one")
	assert.Zero(t, a.pending())
	assert.Equal(t, uint64(1), a.dropped)
}

// One frame fewer than reassemblyWindow leaves the held part in place, so a part
// that is late by less than the window still completes its frame.
func TestReassemblerJoinsAPartThatIsLateByLessThanTheWindow(t *testing.T) {
	const id = 3
	frame := patternFrame(1290)
	parts, ok := splitFrame(frame, id, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, parts, 2)
	now := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(parts[1], now)
	require.Equal(t, fragmentHeld, outcome)
	passFrames(t, &a, id+1, reassemblyWindow-1, now)

	whole, outcome := a.feed(parts[0], now)
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(frame, whole))
	assert.Zero(t, a.dropped)
}

// A part count that differs from the held one discards the part that brings it
// only when both can be of one frame. Past the window the held parts are of an
// earlier frame, and the part starts the later one.
func TestReassemblerKeepsAPartWhoseIDCameRoundWithAnotherCount(t *testing.T) {
	const id = 5
	later := patternFrame(1290)
	earlierParts, ok := splitFrame(patternFrame(1290), id, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, earlierParts, 2)
	laterParts, ok := splitFrame(later, id, 600, centreSplit)
	require.True(t, ok)
	require.Len(t, laterParts, 3)
	now := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(earlierParts[1], now)
	require.Equal(t, fragmentHeld, outcome)
	passFrames(t, &a, id+1, reassemblyWindow, now)

	whole := feedAll(t, &a, laterParts, now)
	assert.True(t, bytes.Equal(later, whole))
	assert.Zero(t, a.pending())
	assert.Equal(t, uint64(1), a.dropped, "only the earlier frame is given up")
}

// A frame that takes the slot of an earlier one through a repeated index has a
// window of its own: the frames that took a slot are counted from its first
// part and not from the first part of the frame it replaced.
func TestReassemblerCountsTheWindowOfAReplacingFrameFromItsOwnFirstPart(t *testing.T) {
	const id = 3
	later := patternFrame(1300)
	earlierParts, ok := splitFrame(patternFrame(1290), id, 1243, centreSplit)
	require.True(t, ok)
	laterParts, ok := splitFrame(later, id, 1243, centreSplit)
	require.True(t, ok)
	now := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(earlierParts[0], now)
	require.Equal(t, fragmentHeld, outcome)
	passFrames(t, &a, id+1, reassemblyWindow-1, now)
	_, outcome = a.feed(laterParts[0], now)
	require.Equal(t, fragmentHeld, outcome)
	require.Equal(t, uint64(1), a.dropped)
	passFrames(t, &a, id+reassemblyWindow, 1, now)

	whole, outcome := a.feed(laterParts[1], now)
	require.Equal(t, fragmentComplete, outcome,
		"one frame took a slot after the later frame did, which is inside its window")
	assert.True(t, bytes.Equal(later, whole))
	assert.Equal(t, uint64(1), a.dropped)
}

// The count of the frames that took a slot is modulo 2^64. The distance from a
// slot to the count is the same when the count wraps between the two, on each
// side of the window.
func TestReassemblerMeasuresTheWindowAcrossTheWrapOfItsCount(t *testing.T) {
	const id = 3
	frame := patternFrame(1290)
	parts, ok := splitFrame(frame, id, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, parts, 2)
	now := time.Unix(1000, 0)

	inside := reassembler{opened: math.MaxUint64 - 1}
	_, outcome := inside.feed(parts[1], now)
	require.Equal(t, fragmentHeld, outcome)
	require.Equal(t, uint64(math.MaxUint64), inside.opened)
	passFrames(t, &inside, id+1, reassemblyWindow-1, now)
	require.Equal(t, uint64(reassemblyWindow-2), inside.opened, "the count wrapped")

	whole, outcome := inside.feed(parts[0], now)
	require.Equal(t, fragmentComplete, outcome, "a slot from before the wrap is inside the window after it")
	assert.True(t, bytes.Equal(frame, whole))
	assert.Zero(t, inside.dropped)

	outside := reassembler{opened: math.MaxUint64 - 1}
	_, outcome = outside.feed(parts[1], now)
	require.Equal(t, fragmentHeld, outcome)
	passFrames(t, &outside, id+1, reassemblyWindow, now)
	require.Equal(t, uint64(reassemblyWindow-1), outside.opened, "the count wrapped")

	got, outcome := outside.feed(parts[0], now)
	require.Equal(t, fragmentHeld, outcome, "a slot from before the wrap is past the window after it")
	require.Nil(t, got)
	assert.Equal(t, 1, outside.pending())
	assert.Equal(t, uint64(1), outside.dropped)
}

func TestReassemblerDoesNotAliasTheFragmentBuffer(t *testing.T) {
	frame := patternFrame(1290)
	parts, ok := splitFrame(frame, 3, 1243, centreSplit)
	require.True(t, ok)
	now := time.Unix(1000, 0)

	var a reassembler
	first := append([]byte(nil), parts[0]...)
	_, _ = a.feed(first, now)
	for i := fragHeaderLen; i < len(first); i++ {
		first[i] = 0
	}
	whole, outcome := a.feed(parts[1], now)
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(frame, whole), "the reassembler kept a reference to the caller's buffer")
}

func TestReassemblerDiscardsAFrameThatLosesAPart(t *testing.T) {
	frame := patternFrame(1290)
	lost, ok := splitFrame(frame, 3, 1243, centreSplit)
	require.True(t, ok)
	next, ok := splitFrame(frame, 4, 1243, centreSplit)
	require.True(t, ok)
	start := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(lost[0], start)
	require.Equal(t, fragmentHeld, outcome)
	require.Equal(t, 1, a.pending())

	_, outcome = a.feed(next[0], start.Add(reassemblyTimeout))
	require.Equal(t, fragmentHeld, outcome)
	require.Equal(t, 2, a.pending(), "a frame exactly at the age limit is still held")

	whole, outcome := a.feed(next[1], start.Add(reassemblyTimeout+time.Millisecond))
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(frame, whole))
	assert.Zero(t, a.pending(), "the incomplete frame must have aged out")
	assert.Equal(t, uint64(1), a.dropped)

	_, outcome = a.feed(lost[1], start.Add(reassemblyTimeout+2*time.Millisecond))
	assert.Equal(t, fragmentHeld, outcome,
		"a part that arrives after its frame aged out starts again and cannot complete")
}

func TestReassemblerDiscardsOnCountMismatch(t *testing.T) {
	two, ok := splitFrame(patternFrame(1290), 5, 1243, centreSplit)
	require.True(t, ok)
	require.Len(t, two, 2)
	three, ok := splitFrame(patternFrame(1290), 5, 600, centreSplit)
	require.True(t, ok)
	require.Len(t, three, 3)
	now := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(two[0], now)
	require.Equal(t, fragmentHeld, outcome)
	got, outcome := a.feed(three[1], now)
	require.Equal(t, fragmentCountMismatch, outcome)
	require.Nil(t, got)
	assert.Zero(t, a.pending(), "both the held parts and the new one are discarded")
	assert.Equal(t, uint64(1), a.dropped)
}

func TestReassemblerRejectsMalformedFragments(t *testing.T) {
	good, ok := splitFrame(patternFrame(1290), 5, 1243, centreSplit)
	require.True(t, ok)
	mutate := func(change func(f []byte) []byte) []byte {
		return change(append([]byte(nil), good[0]...))
	}

	tests := map[string][]byte{
		"header only":       good[0][:fragHeaderLen],
		"shorter than that": good[0][:fragHeaderLen-1],
		"empty":             nil,
		"count zero":        mutate(func(f []byte) []byte { f[8] = 0; return f }),
		"count one":         mutate(func(f []byte) []byte { f[8] = 1; return f }),
		"count five":        mutate(func(f []byte) []byte { f[8] = maxFragments + 1; return f }),
		"index is count":    mutate(func(f []byte) []byte { f[7] = f[8]; return f }),
		"index past count":  mutate(func(f []byte) []byte { f[7] = 200; return f }),
		"probe request":     buildMTUProbe(mtuProbeRequest, 1, 64),
		"probe reply":       buildMTUProbe(mtuProbeReply, 1, 64),
		"other protocol":    buildPPPFrame(0x0021, patternFrame(64)),
		"no address field":  mutate(func(f []byte) []byte { f[0] = 0x00; return f }),
		"unknown kind":      mutate(func(f []byte) []byte { f[4] = 3; return f }),
	}
	now := time.Unix(1000, 0)
	for name, frame := range tests {
		var a reassembler
		got, outcome := a.feed(frame, now)
		assert.Equal(t, fragmentMalformed, outcome, name)
		assert.Nil(t, got, name)
		assert.Zero(t, a.pending(), name)
		assert.Equal(t, uint64(1), a.dropped, name)
	}
}

func TestReassemblerEvictsTheOldestIncompleteFrame(t *testing.T) {
	start := time.Unix(1000, 0)
	var a reassembler
	firsts := make([][][]byte, reassemblySlots+1)
	for i := range firsts {
		parts, ok := splitFrame(patternFrame(1290+i), uint16(100+i), 1243, centreSplit)
		require.True(t, ok)
		firsts[i] = parts
	}
	for i := 0; i < reassemblySlots; i++ {
		_, outcome := a.feed(firsts[i][0], start.Add(time.Duration(i)*time.Millisecond))
		require.Equal(t, fragmentHeld, outcome)
	}
	require.Equal(t, reassemblySlots, a.pending())
	require.Zero(t, a.dropped)

	_, outcome := a.feed(firsts[reassemblySlots][0], start.Add(10*time.Millisecond))
	require.Equal(t, fragmentHeld, outcome)
	require.Equal(t, reassemblySlots, a.pending())
	require.Equal(t, uint64(1), a.dropped)

	_, outcome = a.feed(firsts[0][1], start.Add(11*time.Millisecond))
	assert.Equal(t, fragmentHeld, outcome, "the oldest frame was evicted, so its last part completes nothing")

	for i := 2; i <= reassemblySlots; i++ {
		whole, outcome := a.feed(firsts[i][1], start.Add(12*time.Millisecond))
		require.Equal(t, fragmentComplete, outcome, "frame %d was not the oldest and must survive", i)
		assert.True(t, bytes.Equal(patternFrame(1290+i), whole))
	}
}

func TestReassemblerHoldsABoundedAmountWhateverArrives(t *testing.T) {
	var a reassembler
	now := time.Unix(1000, 0)
	payload := patternFrame(1443)
	for i := 0; i < 10000; i++ {
		frame := make([]byte, fragHeaderLen+len(payload))
		frame[0], frame[1] = 0xFF, 0x03
		binary.BigEndian.PutUint16(frame[2:4], pppProtoMTUProbe)
		frame[4] = pppFragment
		binary.BigEndian.PutUint16(frame[5:7], uint16(i))
		frame[7] = 0
		frame[8] = maxFragments
		copy(frame[fragHeaderLen:], payload)
		got, _ := a.feed(frame, now.Add(time.Duration(i)*time.Microsecond))
		require.Nil(t, got)
		require.LessOrEqual(t, a.pending(), reassemblySlots)
	}
	held := 0
	for i := range a.slots {
		held += a.slots[i].size
	}
	assert.LessOrEqual(t, held, reassemblySlots*maxFragmentedFrame)
}

func TestReassemblerDropsAFrameLongerThanAnyEndpointAccepts(t *testing.T) {
	part := func(index uint8, payload []byte) []byte {
		f := make([]byte, fragHeaderLen+len(payload))
		f[0], f[1] = 0xFF, 0x03
		binary.BigEndian.PutUint16(f[2:4], pppProtoMTUProbe)
		f[4] = pppFragment
		binary.BigEndian.PutUint16(f[5:7], 77)
		f[7] = index
		f[8] = 2
		copy(f[fragHeaderLen:], payload)
		return f
	}
	now := time.Unix(1000, 0)

	var a reassembler
	_, outcome := a.feed(part(0, patternFrame(1000)), now)
	require.Equal(t, fragmentHeld, outcome)
	got, outcome := a.feed(part(1, patternFrame(maxFragmentedFrame-1000+1)), now)
	require.Equal(t, fragmentTooLong, outcome)
	require.Nil(t, got)
	assert.Zero(t, a.pending())
	assert.Equal(t, uint64(1), a.dropped)

	var b reassembler
	_, _ = b.feed(part(0, patternFrame(1000)), now)
	got, outcome = b.feed(part(1, patternFrame(maxFragmentedFrame-1000)), now)
	require.Equal(t, fragmentComplete, outcome, "a frame of exactly the limit is delivered")
	assert.Len(t, got, maxFragmentedFrame)
}

// A private frame must never reach an endpoint, also when it arrives in parts.
func TestReassemblerDropsAResultThatIsAPrivateFrame(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, inner := range map[string][]byte{
		"probe request": buildMTUProbe(mtuProbeRequest, 5, 1290),
		"probe reply":   buildMTUProbe(mtuProbeReply, 5, 1290),
		"fragment":      append([]byte{0xFF, 0x03, 0x40, 0x01, pppFragment, 0, 1, 0, 2}, patternFrame(1281)...),
	} {
		parts, ok := splitFrame(inner, 11, 1243, centreSplit)
		require.True(t, ok, name)
		var a reassembler
		_, outcome := a.feed(parts[0], now)
		require.Equal(t, fragmentHeld, outcome, name)
		got, outcome := a.feed(parts[1], now)
		assert.Equal(t, fragmentPrivate, outcome, name)
		assert.Nil(t, got, name)
		assert.Equal(t, uint64(1), a.dropped, name)
	}
}

func TestFragmentIDWrapsWithoutConfusingFrames(t *testing.T) {
	now := time.Unix(1000, 0)
	var a reassembler
	for _, id := range []uint16{65534, 65535, 0, 1} {
		frame := patternFrame(1290 + int(id%7))
		parts, ok := splitFrame(frame, id, 1243, centreSplit)
		require.True(t, ok)
		whole := feedAll(t, &a, parts, now)
		assert.True(t, bytes.Equal(frame, whole), "id %d", id)
	}

	last, ok := splitFrame(patternFrame(1290), 65535, 1243, centreSplit)
	require.True(t, ok)
	first, ok := splitFrame(patternFrame(1300), 0, 1243, centreSplit)
	require.True(t, ok)
	_, _ = a.feed(last[0], now)
	_, _ = a.feed(first[0], now)
	whole, outcome := a.feed(first[1], now)
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(patternFrame(1300), whole))
	whole, outcome = a.feed(last[1], now)
	require.Equal(t, fragmentComplete, outcome)
	assert.True(t, bytes.Equal(patternFrame(1290), whole))
	assert.Zero(t, a.dropped)
}

func TestFragmentOutcomeNamesAreDistinct(t *testing.T) {
	seen := map[string]fragmentOutcome{}
	for o := fragmentHeld; o <= fragmentPrivate; o++ {
		name := o.String()
		assert.NotEqual(t, "unknown", name)
		_, dup := seen[name]
		assert.False(t, dup, "%q names two outcomes", name)
		seen[name] = o
	}
	assert.Equal(t, "unknown", fragmentOutcome(200).String())
}
