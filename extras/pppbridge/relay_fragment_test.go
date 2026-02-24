package pppbridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/ppp"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// budgetDataIO is one end of a framePair with a per-frame budget that a test
// can change while a relay runs, and a record of every frame it accepted.
type budgetDataIO struct {
	*pairedDataIO
	budget atomic.Int64

	// loseFragmentIndex, when not negative, makes the transport accept and then
	// lose every fragment frame with that index, as a path that drops one
	// datagram does.
	loseFragmentIndex atomic.Int32

	// refuseFragments makes the transport refuse every fragment frame as too
	// large, as a budget that fell between the refusal and the split would.
	refuseFragments atomic.Bool

	mu       sync.Mutex
	accepted [][]byte
}

func newBudgetDataIO(end *pairedDataIO, budget int) *budgetDataIO {
	d := &budgetDataIO{pairedDataIO: end}
	d.budget.Store(int64(budget))
	d.loseFragmentIndex.Store(-1)
	return d
}

func (d *budgetDataIO) SendData(frame []byte) error {
	budget := int(d.budget.Load())
	if budget > 0 && len(frame) > budget {
		return &ppp.FrameTooLargeError{FrameSize: len(frame), MaxSize: budget}
	}
	kind, _, private := parseMTUProbe(frame)
	fragment := private && kind == pppFragment
	if fragment && d.refuseFragments.Load() {
		return &ppp.FrameTooLargeError{FrameSize: len(frame), MaxSize: len(frame) - 1}
	}
	d.mu.Lock()
	d.accepted = append(d.accepted, append([]byte(nil), frame...))
	d.mu.Unlock()
	if fragment && int32(frame[7]) == d.loseFragmentIndex.Load() {
		return nil
	}
	return d.pairedDataIO.SendData(frame)
}

func (d *budgetDataIO) sent() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([][]byte(nil), d.accepted...)
}

// sizedBudgetDataIO also reports its budget, so the MTU probe loop runs.
type sizedBudgetDataIO struct{ *budgetDataIO }

func (d sizedBudgetDataIO) MaxFrameSize() int { return int(d.budget.Load()) }

// fragmentLink is two relays joined by a transport with a budget, each with an
// endpoint the test drives.
type fragmentLink struct {
	pair              *framePair
	nearData, farData *budgetDataIO
	nearEP, farEP     *frameRWSpy
	near, far         *relay
	nearOversize      atomic.Uint64
	farOversize       atomic.Uint64
	nearDone, farDone chan error
}

// newFragmentLink builds the two relays. nearSplits and farSplits say what each
// was told about its peer.
func newFragmentLink(t *testing.T, budget int, nearSplits, farSplits bool) *fragmentLink {
	t.Helper()
	l := &fragmentLink{
		pair:     newFramePair(64),
		nearEP:   newFrameRWSpy(),
		farEP:    newFrameRWSpy(),
		nearDone: make(chan error, 1),
		farDone:  make(chan error, 1),
	}
	a, b := l.pair.ends()
	l.nearData = newBudgetDataIO(a, budget)
	l.farData = newBudgetDataIO(b, budget)

	l.near = newRelay(l.nearData, l.nearEP, zap.NewNop(), &l.nearOversize)
	l.near.PeerReassembles = nearSplits
	l.near.splitIntn = centreSplit
	l.far = newRelay(l.farData, l.farEP, zap.NewNop(), &l.farOversize)
	l.far.PeerReassembles = farSplits
	l.far.splitIntn = centreSplit

	go func() { l.nearDone <- l.near.run(context.Background()) }()
	go func() { l.farDone <- l.far.run(context.Background()) }()
	t.Cleanup(func() {
		l.pair.shutdown()
		l.nearEP.close()
		l.farEP.close()
		<-l.nearDone
		<-l.farDone
	})
	return l
}

func (l *fragmentLink) requireRunning(t *testing.T) {
	t.Helper()
	select {
	case err := <-l.nearDone:
		t.Fatalf("the near relay ended: %v", err)
	case err := <-l.farDone:
		t.Fatalf("the far relay ended: %v", err)
	default:
	}
}

func isFragment(frame []byte) bool {
	kind, _, private := parseMTUProbe(frame)
	return private && kind == pppFragment
}

// smallestIPv6Frame is the frame of a 1280-octet packet on a Multilink link:
// the packet, the Multilink header and the PPP header.
func smallestIPv6Frame() []byte {
	return buildPPPFrame(0x003D, patternFrame(ipv6MinMTU+MLPPPOverhead))
}

// smallestBudget is the lowest datagram budget a working path reports.
const smallestBudget = 1243

func TestRelaySplitsAFrameAboveTheBudgetAndThePeerRebuildsIt(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, true, true)
	frame := smallestIPv6Frame()
	require.Greater(t, len(frame), smallestBudget)

	l.nearEP.queueRaw(frame)
	got := l.farEP.nextRawFrame(t)
	assert.True(t, bytes.Equal(frame, got), "the frame that reached the far endpoint changed")

	require.Eventually(t, func() bool { return l.near.counters.Read().TxFrames == 1 },
		testTimeout, time.Millisecond)
	assert.Equal(t, Snapshot{TxBytes: uint64(len(frame)), TxFrames: 1}, l.near.counters.Read(),
		"a split frame is one frame of its own length to the sender")
	assert.Equal(t, Snapshot{RxBytes: uint64(len(frame)), RxFrames: 1}, l.far.counters.Read(),
		"a rebuilt frame is one frame of its own length to the receiver")
	assert.Zero(t, l.nearOversize.Load(), "a frame that was split is not an oversize drop")
	assert.Equal(t, uint64(1), l.near.fragmentedSent.Load())
	assert.Equal(t, uint64(1), l.far.reassembled.Load())
	assert.Zero(t, l.far.reassemblyDropped.Load())

	sent := l.nearData.sent()
	require.Len(t, sent, 2, "1290 octets on a budget of 1243 is two datagrams")
	for _, part := range sent {
		assert.True(t, isFragment(part))
		assert.LessOrEqual(t, len(part), smallestBudget)
	}
	assert.Equal(t, sent[0][5:7], sent[1][5:7], "both parts name the same frame")
	l.farEP.assertSilent(t, "one frame went in, so one frame comes out")
}

func TestRelaySplitsInBothDirections(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, true, true)
	up, down := smallestIPv6Frame(), buildPPPFrame(0x0057, patternFrame(1400))

	l.nearEP.queueRaw(up)
	l.farEP.queueRaw(down)
	assert.True(t, bytes.Equal(up, l.farEP.nextRawFrame(t)))
	assert.True(t, bytes.Equal(down, l.nearEP.nextRawFrame(t)))
}

func TestRelayKeepsFrameOrderAroundASplit(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, true, true)
	frames := [][]byte{
		buildPPPFrame(0x0021, patternFrame(40)),
		smallestIPv6Frame(),
		buildPPPFrame(0x0021, patternFrame(41)),
		buildPPPFrame(0x0057, patternFrame(1300)),
		buildPPPFrame(0x0021, patternFrame(42)),
	}
	for _, f := range frames {
		l.nearEP.queueRaw(f)
	}
	for i, want := range frames {
		assert.True(t, bytes.Equal(want, l.farEP.nextRawFrame(t)), "frame %d", i)
	}
	sent := l.nearData.sent()
	require.Len(t, sent, 7)
	ids := map[uint16]int{}
	for _, f := range sent {
		if isFragment(f) {
			ids[uint16(f[5])<<8|uint16(f[6])]++
		}
	}
	assert.Len(t, ids, 2, "each split frame has its own id")
	assert.True(t, isFragment(sent[1]) && isFragment(sent[2]), "the parts of one frame are sent back to back")
	assert.Equal(t, sent[1][5:7], sent[2][5:7])
}

func TestRelayDoesNotSplitTowardsAPeerThatDidNotDeclareReassembly(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, false, true)
	small := buildPPPFrame(0x0021, patternFrame(100))

	l.nearEP.queueRaw(smallestIPv6Frame())
	l.nearEP.queueRaw(small)

	assert.True(t, bytes.Equal(small, l.farEP.nextRawFrame(t)),
		"only the frame that fits may arrive")
	assert.Equal(t, uint64(1), l.nearOversize.Load(), "the large frame is an oversize drop")
	require.Eventually(t, func() bool { return l.near.counters.Read().TxFrames == 1 },
		testTimeout, time.Millisecond)
	assert.Equal(t, Snapshot{TxBytes: uint64(len(small)), TxFrames: 1}, l.near.counters.Read())
	assert.Zero(t, l.near.fragmentedSent.Load())
	for _, f := range l.nearData.sent() {
		assert.False(t, isFragment(f), "no fragment may be sent to a peer that drops them")
	}
	l.requireRunning(t)
}

func TestRelayStopsSplittingWhenTheBudgetGrows(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, true, true)
	frame := smallestIPv6Frame()

	l.nearEP.queueRaw(frame)
	assert.True(t, bytes.Equal(frame, l.farEP.nextRawFrame(t)))
	require.Len(t, l.nearData.sent(), 2)

	l.nearData.budget.Store(1400)
	l.nearEP.queueRaw(frame)
	assert.True(t, bytes.Equal(frame, l.farEP.nextRawFrame(t)))

	sent := l.nearData.sent()
	require.Len(t, sent, 3, "the second frame fits and goes out whole")
	assert.True(t, bytes.Equal(frame, sent[2]))
	assert.Equal(t, uint64(1), l.near.fragmentedSent.Load())
	require.Eventually(t, func() bool { return l.near.counters.Read().TxFrames == 2 },
		testTimeout, time.Millisecond)
	assert.Equal(t, uint64(2*len(frame)), l.near.counters.Read().TxBytes)
}

func TestRelayDropsAFrameThatNeedsMoreThanTheLargestSplit(t *testing.T) {
	l := newFragmentLink(t, 300, true, true)
	small := buildPPPFrame(0x0021, patternFrame(100))

	l.nearEP.queueRaw(smallestIPv6Frame())
	l.nearEP.queueRaw(small)

	assert.True(t, bytes.Equal(small, l.farEP.nextRawFrame(t)))
	assert.Equal(t, uint64(1), l.nearOversize.Load())
	assert.Zero(t, l.near.fragmentedSent.Load())
	l.requireRunning(t)
}

func TestRelayCountsAFrameWhosePartIsRefusedAsDropped(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, true, true)
	l.nearData.refuseFragments.Store(true)
	small := buildPPPFrame(0x0021, patternFrame(100))

	l.nearEP.queueRaw(smallestIPv6Frame())
	l.nearEP.queueRaw(small)

	assert.True(t, bytes.Equal(small, l.farEP.nextRawFrame(t)))
	assert.Equal(t, uint64(1), l.nearOversize.Load())
	assert.Zero(t, l.near.fragmentedSent.Load())
	require.Eventually(t, func() bool { return l.near.counters.Read().TxFrames == 1 },
		testTimeout, time.Millisecond, "the small frame was carried")
	assert.Equal(t, uint64(len(small)), l.near.counters.Read().TxBytes, "only the small frame was carried")
	l.requireRunning(t)
}

func TestRelaySurvivesTheLossOfOnePart(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, true, true)
	l.nearData.loseFragmentIndex.Store(1)
	small := buildPPPFrame(0x0021, patternFrame(100))

	l.nearEP.queueRaw(smallestIPv6Frame())
	l.nearEP.queueRaw(small)
	assert.True(t, bytes.Equal(small, l.farEP.nextRawFrame(t)),
		"the frame that lost a part is not delivered, and the next frame is")
	assert.Zero(t, l.far.reassembled.Load())

	l.nearData.loseFragmentIndex.Store(-1)
	frame := smallestIPv6Frame()
	l.nearEP.queueRaw(frame)
	assert.True(t, bytes.Equal(frame, l.farEP.nextRawFrame(t)), "a later split frame still arrives")
	l.requireRunning(t)
}

func TestRelayEndsWhenThePartCannotBeSentAtAll(t *testing.T) {
	pair := newFramePair(4)
	a, _ := pair.ends()
	data := &failFragmentsDataIO{budgetDataIO: newBudgetDataIO(a, smallestBudget)}
	ep := newFrameRWSpy()
	t.Cleanup(func() { pair.shutdown(); ep.close() })

	r := newRelay(data, ep, zap.NewNop(), nil)
	r.PeerReassembles = true
	r.splitIntn = centreSplit
	errCh := make(chan error, 1)
	go func() { errCh <- r.run(context.Background()) }()

	ep.queueRaw(smallestIPv6Frame())
	select {
	case err := <-errCh:
		var re *relayError
		require.ErrorAs(t, err, &re)
		assert.False(t, re.fromEndpoint, "a transport that failed is not the endpoint's fault")
		assert.ErrorIs(t, err, io.ErrClosedPipe)
	case <-time.After(testTimeout):
		t.Fatal("a dead transport must end the relay, also in the middle of a split")
	}
}

// failFragmentsDataIO fails every fragment frame with an error that is not a
// size refusal.
type failFragmentsDataIO struct{ *budgetDataIO }

func (d *failFragmentsDataIO) SendData(frame []byte) error {
	if isFragment(frame) {
		return io.ErrClosedPipe
	}
	return d.budgetDataIO.SendData(frame)
}

// The probe measures the path at the size of one datagram. Splitting it would
// measure nothing, so it keeps the budget's size and is sent whole.
func TestProbeKeepsTheBudgetSizeAndIsNeverSplit(t *testing.T) {
	pair := newFramePair(64)
	a, b := pair.ends()
	nearData := newBudgetDataIO(a, smallestBudget)
	farData := newBudgetDataIO(b, smallestBudget)
	nearEP, farEP := newFrameRWSpy(), newFrameRWSpy()

	near := newRelay(sizedBudgetDataIO{nearData}, nearEP, zap.NewNop(), nil)
	near.PeerReassembles = true
	near.ProbeInterval, near.ProbeGrace, near.ProbeFailures = 20*time.Millisecond, time.Millisecond, 3
	far := newRelay(farData, farEP, zap.NewNop(), nil)
	far.PeerReassembles = true

	nearDone, farDone := make(chan error, 1), make(chan error, 1)
	go func() { nearDone <- near.run(context.Background()) }()
	go func() { farDone <- far.run(context.Background()) }()
	t.Cleanup(func() {
		pair.shutdown()
		nearEP.close()
		farEP.close()
		<-nearDone
		<-farDone
	})

	probes := func() [][]byte {
		var out [][]byte
		for _, f := range nearData.sent() {
			if kind, _, ok := parseMTUProbe(f); ok && kind == mtuProbeRequest {
				out = append(out, f)
			}
		}
		return out
	}
	require.Eventually(t, func() bool { return len(probes()) >= 2 }, testTimeout, 5*time.Millisecond)

	for _, p := range probes() {
		assert.Len(t, p, smallestBudget, "a probe is as long as the budget")
	}
	for _, f := range nearData.sent() {
		assert.False(t, isFragment(f), "nothing was above the budget, so nothing may be split")
	}
	require.Eventually(t, func() bool { return near.lastProbeSeq.Load() >= 1 }, testTimeout, 5*time.Millisecond,
		"the far relay must answer the probe")
	farEP.assertSilent(t, "a probe never reaches the endpoint")
}

// A relay reassembles whatever it was told about its peer: the declaration
// governs what it sends, not what it accepts.
func TestRelayReassemblesWithoutBeingToldThePeerDoes(t *testing.T) {
	l := newFragmentLink(t, smallestBudget, true, false)
	frame := smallestIPv6Frame()

	l.nearEP.queueRaw(frame)
	assert.True(t, bytes.Equal(frame, l.farEP.nextRawFrame(t)))
}

func TestBridgePassesThePeerDeclarationToItsRelay(t *testing.T) {
	tests := []struct {
		name     string
		declares func() bool
		split    bool
	}{
		{"peer declared reassembly", func() bool { return true }, true},
		{"peer did not declare it", func() bool { return false }, false},
		{"nothing is known about the peer", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pair := newFramePair(64)
			clientEnd, serverEnd := pair.ends()
			client := newBudgetDataIO(clientEnd, smallestBudget)
			pppd, in, out := newScriptedPPPD(t)
			control, peerControl := net.Pipe()

			b := &Bridge{
				NoSpawn:         true,
				Logger:          zap.NewNop(),
				In:              in,
				Out:             out,
				PeerReassembles: tt.declares,
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- b.Run(ctx, func() (io.ReadWriteCloser, ppp.PPPDataIO, func(), error) {
					return control, client, func() {}, nil
				})
			}()
			t.Cleanup(func() {
				cancel()
				pair.shutdown()
				_ = control.Close()
				_ = peerControl.Close()
				select {
				case <-done:
				case <-time.After(testTimeout):
					t.Error("Bridge.Run did not return")
				}
			})

			received := make(chan []byte, 8)
			go func() {
				for {
					f, err := serverEnd.ReceiveData()
					if err != nil {
						return
					}
					received <- f
				}
			}()
			next := func() []byte {
				select {
				case f := <-received:
					return f
				case <-time.After(testTimeout):
					t.Fatal("timed out waiting for a frame on the transport")
					return nil
				}
			}

			first := buildPPPFrame(0xC021, patternFrame(20))
			pppd.send(first)
			require.True(t, bytes.Equal(first, next()))

			pppd.send(smallestIPv6Frame())
			if tt.split {
				assert.True(t, isFragment(next()), "a peer that reassembles is sent fragments")
				assert.True(t, isFragment(next()))
				assert.Zero(t, b.OversizeDropped())
				return
			}
			require.Eventually(t, func() bool { return b.OversizeDropped() == 1 }, testTimeout, time.Millisecond,
				"without the declaration the frame is dropped and counted")
			for _, f := range client.sent() {
				assert.False(t, isFragment(f))
			}
		})
	}
}

func TestLinkMRUForPPPD(t *testing.T) {
	tests := []struct {
		name     string
		measured int
		fragment bool
		want     int
	}{
		{"unknown stays unknown", 0, false, 0},
		{"unknown stays unknown with the agreement", 0, true, 0},
		{"narrow path without the agreement", 1239, false, 1239},
		{"narrow path with the agreement", 1239, true, MinIPv6LinkMRU},
		{"one below the floor", MinIPv6LinkMRU - 1, true, MinIPv6LinkMRU},
		{"exactly the floor", MinIPv6LinkMRU, true, MinIPv6LinkMRU},
		{"one above the floor", MinIPv6LinkMRU + 1, true, MinIPv6LinkMRU + 1},
		{"wide path is not changed", 1390, true, 1390},
		{"wide path without the agreement", 1390, false, 1390},
		{"very small figure without the agreement", 600, false, 600},
		{"very small figure with the agreement", 600, true, MinIPv6LinkMRU},
		{"reliable streams", 65531, false, 65531},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, LinkMRUForPPPD(tt.measured, tt.fragment))
		})
	}
	assert.Equal(t, 1286, MinIPv6LinkMRU)
	assert.Equal(t, 1280, MinIPv6LinkMRU-MLPPPOverhead, "the bundle above the smallest link keeps IPv6")
}

func TestBuildPPPDArgsUsesTheSessionFigure(t *testing.T) {
	h := &ServerPPPHandler{Logger: zap.NewNop()}

	args, mtu := h.buildPPPDArgs("192.0.2.1", "192.0.2.2", "alice", testAddr(), 0, LinkMRUForPPPD(1239, true))
	assert.Subset(t, args, []string{"mtu", "1280", "mru", "1286"})
	assert.Equal(t, 1280, mtu, "with the agreement a narrow path still gives an interface that keeps IPv6")

	args, mtu = h.buildPPPDArgs("192.0.2.1", "192.0.2.2", "alice", testAddr(), 0, LinkMRUForPPPD(1239, false))
	assert.Subset(t, args, []string{"mtu", "1233", "mru", "1239"})
	assert.Equal(t, 1233, mtu, "without it the link stays at what one datagram carries")

	args, mtu = h.buildPPPDArgs("192.0.2.1", "192.0.2.2", "alice", testAddr(), 0, LinkMRUForPPPD(1390, true))
	assert.Subset(t, args, []string{"mtu", "1384", "mru", "1390"})
	assert.Equal(t, 1384, mtu, "a wide path is not lowered to the floor")

	pinned := &ServerPPPHandler{Logger: zap.NewNop(), MTU: 1200}
	args, mtu = pinned.buildPPPDArgs("192.0.2.1", "192.0.2.2", "alice", testAddr(), 0, LinkMRUForPPPD(1239, true))
	assert.Subset(t, args, []string{"mtu", "1200", "mru", "1200"})
	assert.Equal(t, 1200, mtu, "an operator figure is used as written")
}

// readPPPResponseCaps reads a PPP response and returns its MTU, the capability
// mask at the start of its padding, and the padding itself as it was written.
func readPPPResponseCaps(r io.Reader) (ok bool, mtu int, caps uint8, padding []byte, err error) {
	br := quicvarint.NewReader(r)
	status, err := br.ReadByte()
	if err != nil {
		return false, 0, 0, nil, err
	}
	readBytes := func() ([]byte, error) {
		n, err := quicvarint.Read(br)
		if err != nil {
			return nil, err
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	if _, err = readBytes(); err != nil {
		return false, 0, 0, nil, err
	}
	if _, err = quicvarint.Read(br); err != nil {
		return false, 0, 0, nil, err
	}
	m, err := quicvarint.Read(br)
	if err != nil {
		return false, 0, 0, nil, err
	}
	padding, err = readBytes()
	if err != nil {
		return false, 0, 0, nil, err
	}
	return status == 0, int(m), ppp.ParseCapsMarker(padding), padding, nil
}

// A response that declares capabilities must not differ in length from one
// that does not, and past the marker its padding is the usual alphabet.
func TestWritePPPResponseDeclaresCapabilitiesInThePadding(t *testing.T) {
	for _, caps := range []uint8{0, ppp.CapReassembly, 0xFF} {
		for i := 0; i < 50; i++ {
			var buf bytes.Buffer
			require.NoError(t, writePPPResponse(&buf, true, "OK", 0, 1239, caps))
			ok, mtu, got, padding, err := readPPPResponseCaps(&buf)
			require.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, 1239, mtu)
			assert.Equal(t, caps, got)
			assert.Zero(t, buf.Len(), "the whole message must be consumed")

			require.GreaterOrEqual(t, len(padding), pppRespPaddingMin, "caps %#02x: the padding keeps its length", caps)
			require.Less(t, len(padding), pppRespPaddingMax, "caps %#02x: the padding keeps its length", caps)
			random := padding
			if caps != 0 {
				marker := ppp.CapsMarker(caps)
				require.Equal(t, marker[:], padding[:ppp.CapsMarkerLen], "the marker is the start of the padding")
				random = padding[ppp.CapsMarkerLen:]
			}
			for at, c := range random {
				require.True(t, strings.IndexByte(paddingChars, c) >= 0,
					"caps %#02x: octet %q at %d after the marker is not a padding character", caps, c, at)
			}

			var again bytes.Buffer
			require.NoError(t, writePPPResponse(&again, true, "OK", 0, 1239, caps))
			gotOK, _, _, gotMTU, err := readPPPResponse(&again)
			require.NoError(t, err, "a reader that ignores the padding still parses the response")
			assert.True(t, gotOK)
			assert.Equal(t, 1239, gotMTU)
		}
	}
}

func TestResponseCapsFollowsTheClientDeclaration(t *testing.T) {
	assert.Equal(t, ppp.CapReassembly, responseCaps(ppp.SessionParams{Fragment: true}))
	assert.Zero(t, responseCaps(ppp.SessionParams{}))
	assert.Zero(t, responseCaps(ppp.SessionParams{DataStreams: 2}))
}

// Both server modes answer a client that declared reassembly with the same
// declaration and with the measured MTU, and answer any other client without a
// marker.
func TestHandlersDeclareReassemblyOnlyToAClientThatDeclaredIt(t *testing.T) {
	noTransport := func() (ppp.PPPDataIO, error) { return nil, errors.New("no stream credit") }
	local := &ServerPPPHandler{PPPDPath: "/bin/sh", Logger: zap.NewNop()}
	lac := newTestL2TPHandler(t)
	handlers := map[string]func(control io.ReadWriteCloser, params ppp.SessionParams){
		"local": func(control io.ReadWriteCloser, params ppp.SessionParams) {
			local.HandlePPP(control, params, noTransport, testAddr(), "alice")
		},
		"l2tp": func(control io.ReadWriteCloser, params ppp.SessionParams) {
			lac.HandlePPP(control, params, noTransport, testAddr(), testClientID)
		},
	}
	for name, handle := range handlers {
		for _, fragment := range []bool{true, false} {
			rawCtl, serverCtl := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				handle(serverCtl, ppp.SessionParams{
					ClientMaxFrame: smallestBudget,
					ServerMaxFrame: smallestBudget,
					Fragment:       fragment,
				})
			}()

			ok, mtu, caps, _, err := readPPPResponseCaps(rawCtl)
			require.NoError(t, err, name)
			assert.True(t, ok, name)
			assert.Equal(t, smallestBudget-PPPHeaderLen, mtu,
				"%s: the MTU on the wire is the measured figure", name)
			if fragment {
				assert.Equal(t, ppp.CapReassembly, caps, name)
			} else {
				assert.Zero(t, caps, name)
			}

			go func() { _, _ = io.Copy(io.Discard, rawCtl) }()
			select {
			case <-done:
			case <-time.After(testTimeout):
				t.Fatalf("%s: HandlePPP did not return", name)
			}
			_ = rawCtl.Close()
		}
	}
}
