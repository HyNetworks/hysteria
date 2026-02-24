package pppbridge

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/ppp"
	"github.com/apernet/hysteria/extras/v2/l2tp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// Where the LAC puts a subscriber whose LNS does not answer.
//
// Each test stands up the LNSes of one group as sockets on the loopback
// interface, each of which can be told to say nothing, to refuse every call, or
// to take it. The handler is driven the way the server drives it, and what is
// checked is what the two audiences see: the reason on the client's control
// stream, and the operator's log.

type stubMode int

const (
	stubSilent stubMode = iota
	stubRefusing
	stubAccepting
)

// stubLNS answers the tunnel and call handshakes according to its mode, and
// counts what it was asked. It keeps sequence state for each LAC socket, so a
// tunnel that is set up after another one died starts clean.
type stubLNS struct {
	conn *net.UDPConn
	addr string

	mu        sync.Mutex
	mode      stubMode
	peers     map[string]*stubPeer
	datagrams int
	sccrqs    int
	iccns     int
	cdns      int
	nextSID   uint16
}

type stubPeer struct {
	ns     uint16
	nr     uint16
	lacTID uint16
	seen   map[uint16]bool
}

const (
	stubRefusalResult uint16 = 2
	stubRefusalError  uint16 = 4
	stubRefusalText          = "no resources for this call"
)

func newStubLNS(t *testing.T, mode stubMode) *stubLNS {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	s := &stubLNS{
		conn:    conn,
		addr:    conn.LocalAddr().String(),
		mode:    mode,
		peers:   make(map[string]*stubPeer),
		nextSID: 0x3000,
	}
	go s.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return s
}

func (s *stubLNS) setMode(mode stubMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = mode
}

func (s *stubLNS) counts() (datagrams, sccrqs, iccns, cdns int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.datagrams, s.sccrqs, s.iccns, s.cdns
}

func (s *stubLNS) serve() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.handle(addr, append([]byte(nil), buf[:n]...))
	}
}

func (s *stubLNS) handle(addr *net.UDPAddr, raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.datagrams++
	if s.mode == stubSilent {
		return
	}
	hdr, off, err := l2tp.DecodeHeader(raw)
	if err != nil || !hdr.IsControl || off >= len(raw) {
		return
	}
	avps, err := l2tp.DecodeAVPs(raw[off:])
	if err != nil {
		return
	}
	msgType, err := l2tp.GetMessageType(avps)
	if err != nil {
		return
	}

	key := addr.String()
	p := s.peers[key]
	if p == nil || (msgType == l2tp.MsgTypeSCCRQ && hdr.Ns == 0) {
		p = &stubPeer{seen: make(map[uint16]bool)}
		s.peers[key] = p
	}
	ack := func() {
		_, _ = s.conn.WriteToUDP(l2tp.EncodeControlHeader(p.lacTID, 0, p.ns, p.nr, 0), addr)
	}
	reply := func(session uint16, payload []byte) {
		pkt := append(l2tp.EncodeControlHeader(p.lacTID, session, p.ns, p.nr, len(payload)), payload...)
		p.ns++
		_, _ = s.conn.WriteToUDP(pkt, addr)
	}
	if p.seen[hdr.Ns] {
		ack()
		return
	}
	p.seen[hdr.Ns] = true
	p.nr = hdr.Ns + 1

	switch msgType {
	case l2tp.MsgTypeSCCRQ:
		s.sccrqs++
		if a := l2tp.FindAVP(avps, 0, l2tp.AVPAssignedTunnelID); a != nil {
			p.lacTID, _ = l2tp.AVPUint16(a)
		}
		reply(0, buildFakeSCCRP())
	case l2tp.MsgTypeICRQ:
		var lacSID uint16
		if a := l2tp.FindAVP(avps, 0, l2tp.AVPAssignedSessionID); a != nil {
			lacSID, _ = l2tp.AVPUint16(a)
		}
		s.nextSID++
		if s.mode == stubRefusing {
			reply(lacSID, l2tp.BuildCDN(s.nextSID, stubRefusalResult, stubRefusalError, stubRefusalText))
			return
		}
		reply(lacSID, buildFakeICRPFor(s.nextSID))
	case l2tp.MsgTypeICCN:
		s.iccns++
		ack()
	case l2tp.MsgTypeCDN:
		s.cdns++
		ack()
	case l2tp.MsgTypeStopCCN:
	default:
		ack()
	}
}

const (
	failoverGroup    = "grp"
	failoverIdentity = "alice"
	failoverHoldDown = 800 * time.Millisecond
)

// failoverLAC is a handler for one group of two LNSes, of which preferred is
// the one the test identity selects first.
type failoverLAC struct {
	handler   *L2TPPPPHandler
	logs      *observer.ObservedLogs
	preferred *stubLNS
	fallback  *stubLNS
}

// newFailoverLAC builds the group so that the identity's first candidate is
// preferred. The selection hashes the identity onto a position in the list, so
// the list is written in whichever order puts preferred at that position.
func newFailoverLAC(t *testing.T, failover bool, preferred, fallback *stubLNS) *failoverLAC {
	t.Helper()
	list := []l2tp.LNSConfig{{Address: preferred.addr, Weight: 1}, {Address: fallback.addr, Weight: 1}}
	lb := l2tp.NewLoadBalancer(map[string][]l2tp.LNSConfig{failoverGroup: list})
	if first, ok := lb.PickSticky(failoverGroup, failoverIdentity); !ok || first.Address != preferred.addr {
		list[0], list[1] = list[1], list[0]
		lb = l2tp.NewLoadBalancer(map[string][]l2tp.LNSConfig{failoverGroup: list})
	}
	candidates, ok := lb.Candidates(failoverGroup, failoverIdentity)
	require.True(t, ok)
	require.Equal(t, []string{preferred.addr, fallback.addr},
		[]string{candidates[0].Address, candidates[1].Address})

	core, logs := observer.New(zap.InfoLevel)
	logger := zap.New(core)
	tm := l2tp.NewTunnelManager("test-lac", 0, logger)
	tm.ControlRetryBase = 50 * time.Millisecond
	tm.ControlRetryCap = 100 * time.Millisecond
	tm.FastSetupRetries = 1
	tm.HoldDown = failoverHoldDown
	if failover {
		tm.SetFastSetup(list)
	}
	t.Cleanup(func() { _ = tm.Close() })

	return &failoverLAC{
		handler: &L2TPPPPHandler{
			TunnelManager: tm,
			IDRouter:      l2tp.NewIDRouter([]l2tp.RouteRule{{Pattern: "*", Group: failoverGroup}}),
			LoadBalancer:  lb,
			Logger:        logger,
			Failover:      map[string]bool{failoverGroup: failover},
		},
		logs:      logs,
		preferred: preferred,
		fallback:  fallback,
	}
}

// placedCall is one subscriber's PPP request as the handler sees it.
type placedCall struct {
	ctl  net.Conn
	pair *framePair
	done chan struct{}
}

// dial is dialAs for the test identity.
func (l *failoverLAC) dial(t *testing.T) *placedCall {
	t.Helper()
	return l.dialAs(t, failoverIdentity)
}

// patient gives every tunnel that is set up from now on a schedule of one
// second for each of two transmissions. An LNS that says nothing then costs two
// seconds, and an LNS that answers has a second to do it, so a test that needs
// a session to come up does not depend on a reply within milliseconds.
func (l *failoverLAC) patient() {
	l.handler.TunnelManager.ControlRetryBase = time.Second
	l.handler.TunnelManager.ControlRetryCap = time.Second
}

// otherIdentity returns an identity that is not the test identity and has the
// same preferred LNS.
func (l *failoverLAC) otherIdentity(t *testing.T) string {
	t.Helper()
	for i := range 1000 {
		id := fmt.Sprintf("subscriber-%d", i)
		candidates, ok := l.handler.LoadBalancer.Candidates(failoverGroup, id)
		require.True(t, ok)
		if candidates[0].Address == l.preferred.addr {
			return id
		}
	}
	t.Fatal("no identity prefers the preferred LNS")
	return ""
}

// liveIdentities returns how many identities the handler holds a count for.
func (l *failoverLAC) liveIdentities() int {
	l.handler.liveMu.Lock()
	defer l.handler.liveMu.Unlock()
	return len(l.handler.live)
}

// liveOn returns how many live sessions of an identity the handler counts on an
// LNS.
func (l *failoverLAC) liveOn(id string, lns *stubLNS) int {
	l.handler.liveMu.Lock()
	defer l.handler.liveMu.Unlock()
	return l.handler.live[liveIdentity{group: failoverGroup, id: id}][liveLNS{address: lns.addr}]
}

// end closes the subscriber's side of a call, reads the reason, and waits until
// the handler has returned, which is when the count of the session is released.
func (c *placedCall) end(t *testing.T) SessionReason {
	t.Helper()
	c.pair.shutdown()
	r := c.reason(t)
	c.awaitReturn(t)
	return r
}

// awaitReturn waits until the handler has returned.
func (c *placedCall) awaitReturn(t *testing.T) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(5 * testTimeout):
		t.Fatal("the handler did not return")
	}
}

// dialAs runs HandlePPP for an identity and returns once the handler has
// accepted the request, which it does before it looks for an LNS.
func (l *failoverLAC) dialAs(t *testing.T, id string) *placedCall {
	t.Helper()
	clientCtl, serverCtl := net.Pipe()
	pair := newFramePair(8)
	_, serverData := pair.ends()
	c := &placedCall{ctl: clientCtl, pair: pair, done: make(chan struct{})}
	go func() {
		defer close(c.done)
		l.handler.HandlePPP(serverCtl, testParams(),
			func() (ppp.PPPDataIO, error) { return serverData, nil },
			testAddr(), id)
	}()
	t.Cleanup(func() {
		pair.shutdown()
		_ = clientCtl.Close()
	})

	require.NoError(t, clientCtl.SetReadDeadline(time.Now().Add(testTimeout)))
	ok, _, _, _, err := readPPPResponse(clientCtl)
	require.NoError(t, err)
	require.True(t, ok)
	return c
}

// reason reads the reason the handler ends the session with.
func (c *placedCall) reason(t *testing.T) SessionReason {
	t.Helper()
	require.NoError(t, c.ctl.SetReadDeadline(time.Now().Add(5*testTimeout)))
	r, err := ReadSessionReason(c.ctl)
	require.NoError(t, err, "the handler must say why the session ended")
	return r
}

func (c *placedCall) ended() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// awaitActive waits for the line that reports a placed session and returns it.
func (l *failoverLAC) awaitActive(t *testing.T, n int) observer.LoggedEntry {
	t.Helper()
	require.Eventually(t, func() bool {
		return l.logs.FilterMessage("PPP L2TP session active").Len() >= n
	}, 5*testTimeout, 5*time.Millisecond, "session %d was never placed", n)
	return l.logs.FilterMessage("PPP L2TP session active").All()[n-1]
}

func fieldStrings(t *testing.T, e observer.LoggedEntry, key string) []string {
	t.Helper()
	raw, ok := e.ContextMap()[key].([]interface{})
	require.True(t, ok, "log field %s is missing or is not a list", key)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		require.True(t, ok)
		out = append(out, s)
	}
	return out
}

// The preferred LNS says nothing. The subscriber is placed on the next LNS of
// the group, and the operator's log says that this session is not where the
// configuration would put it and why.
func TestL2TPFailoverPlacesTheSessionOnTheNextLNS(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubAccepting))
	lac.patient()
	call := lac.dial(t)

	active := lac.awaitActive(t, 1)
	assert.Equal(t, zapcore.WarnLevel, active.Level, "a session on a fallback is worth a warning")
	fields := active.ContextMap()
	assert.Equal(t, lac.fallback.addr, fields["lns"])
	assert.Equal(t, lac.preferred.addr, fields["preferredLNS"])
	assert.EqualValues(t, 1, fields["rank"])
	trail := fieldStrings(t, active, "trail")
	require.Len(t, trail, 1)
	assert.True(t, strings.HasPrefix(trail[0], lac.preferred.addr+": "), "the trail names the LNS that failed: %q", trail[0])
	assert.Contains(t, trail[0], "recv SCCRP", "and how it failed")

	_, _, iccns, _ := lac.fallback.counts()
	assert.Equal(t, 1, iccns, "the call was connected on the fallback")
	assert.Equal(t, 1, lac.logs.FilterMessage("LNS marked unreachable").Len())
	assert.False(t, call.ended(), "and the session is up")

	call.pair.shutdown()
	assert.Equal(t, ReasonLinkDown, call.reason(t).Code)
}

// No LNS of the group answers. The client is told so, with the number of LNSes
// that were tried and not one address: which machines stand behind a group is
// the operator's to know. The log has each of them with its error.
func TestL2TPFailoverReportsAGroupWithNoReachableLNSWithoutNamingOne(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubSilent))
	call := lac.dial(t)

	got := call.reason(t)
	assert.Equal(t, SessionReason{
		Code:    ReasonLNSUnreachable,
		Message: "no LNS of group grp could be reached (2 tried)",
	}, got)
	assert.False(t, got.Code.Permanent(), "an LNS may come back")
	for _, lns := range []*stubLNS{lac.preferred, lac.fallback} {
		host, port, err := net.SplitHostPort(lns.addr)
		require.NoError(t, err)
		assert.NotContains(t, got.Message, host)
		assert.NotContains(t, got.Message, port)
	}

	failed := lac.logs.FilterMessage("no LNS of the group could be reached").All()
	require.Len(t, failed, 1)
	assert.Equal(t, zapcore.WarnLevel, failed[0].Level)
	trail := fieldStrings(t, failed[0], "trail")
	require.Len(t, trail, 2)
	assert.True(t, strings.HasPrefix(trail[0], lac.preferred.addr+": "))
	assert.True(t, strings.HasPrefix(trail[1], lac.fallback.addr+": "))

	call.awaitReturn(t)
	assert.Zero(t, lac.liveIdentities(), "a placement that failed leaves no count behind")
}

// Every LNS of the group is held down. The session makes one real attempt on
// its first LNS, so that a group whose marks all stand is still tested by each
// redial. The client and the log count that attempt and not the LNSes that were
// passed over.
func TestL2TPFailoverMakesOneRealAttemptWhenEveryLNSIsHeldDown(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubSilent))
	lac.handler.TunnelManager.HoldDown = time.Minute
	first := lac.dial(t)
	require.Equal(t, "no LNS of group grp could be reached (2 tried)", first.reason(t).Message)
	first.awaitReturn(t)
	require.Equal(t, 2, lac.logs.FilterMessage("LNS marked unreachable").Len())

	const failedSetUp = 3
	for _, lns := range []*stubLNS{lac.preferred, lac.fallback} {
		require.Eventually(t, func() bool {
			datagrams, _, _, _ := lns.counts()
			return datagrams >= failedSetUp
		}, 5*testTimeout, 5*time.Millisecond, "the SCCRQ, its retransmission and the StopCCN of the failed set-up")
	}
	preferredBefore, _, _, _ := lac.preferred.counts()
	fallbackBefore, _, _, _ := lac.fallback.counts()
	again := lac.dial(t)
	assert.Equal(t, SessionReason{
		Code:    ReasonLNSUnreachable,
		Message: "no LNS of group grp could be reached (1 tried)",
	}, again.reason(t))
	again.awaitReturn(t)

	preferredAfter, _, _, _ := lac.preferred.counts()
	fallbackAfter, _, _, _ := lac.fallback.counts()
	assert.Greater(t, preferredAfter, preferredBefore, "the first LNS was really tried")
	assert.Equal(t, fallbackBefore, fallbackAfter, "and nothing was sent to the other one")

	failed := lac.logs.FilterMessage("no LNS of the group could be reached").All()
	require.Len(t, failed, 2)
	assert.EqualValues(t, 1, failed[1].ContextMap()["tried"])
	assert.EqualValues(t, 2, failed[1].ContextMap()["heldDown"])
	trail := fieldStrings(t, failed[1], "trail")
	require.Len(t, trail, 3, "two LNSes passed over and one attempt")
	assert.True(t, strings.HasPrefix(trail[2], lac.preferred.addr+": "))
	assert.Equal(t, 2, lac.logs.FilterMessage("LNS marked unreachable").Len(),
		"the attempt of a session that ignores the marks sets none")
}

// The same redial when the first LNS is back inside the hold-down time: the one
// real attempt finds it, and the session is up at once.
func TestL2TPFailoverRedialFindsAnLNSThatReturnedInsideTheHoldDown(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubSilent))
	lac.handler.TunnelManager.HoldDown = time.Minute
	first := lac.dial(t)
	require.Equal(t, ReasonLNSUnreachable, first.reason(t).Code)
	first.awaitReturn(t)

	lac.preferred.setMode(stubAccepting)
	lac.patient()
	again := lac.dial(t)
	active := lac.awaitActive(t, 1)
	assert.Equal(t, lac.preferred.addr, active.ContextMap()["lns"])
	assert.EqualValues(t, 0, active.ContextMap()["rank"])
	assert.Equal(t, 1, lac.logs.FilterMessage("LNS reachable again").Len())
	assert.Equal(t, ReasonLinkDown, again.end(t).Code)
}

// An LNS that answers the ICRQ with a CDN is there, and has ruled on this call.
// The session is not taken to another LNS -- every LAC must keep sending this
// subscriber to the same one -- and the client gets the LNS's own result code.
func TestL2TPFailoverDoesNotFailOverACallTheLNSRefused(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubRefusing), newStubLNS(t, stubAccepting))
	lac.patient()
	call := lac.dial(t)

	assert.Equal(t, SessionReason{
		Code:    ReasonLNSDisconnected,
		Result:  stubRefusalResult,
		Error:   stubRefusalError,
		Message: stubRefusalText,
	}, call.reason(t))

	datagrams, _, _, _ := lac.fallback.counts()
	assert.Zero(t, datagrams, "nothing was sent to the fallback")
	assert.Zero(t, lac.logs.FilterMessage("LNS marked unreachable").Len(), "and the LNS that answered is not marked")
	assert.Equal(t, 1, lac.logs.FilterMessage("the LNS refused the call").Len())

	call.awaitReturn(t)
	assert.Zero(t, lac.liveIdentities(), "a call that the LNS refused leaves no count behind")
}

// With failover off the subscriber's one LNS is tried and the second LNS of the
// group is never contacted. The client is told that the session could not be
// established and nothing else: the address of the LNS and the error are for the
// operator, and they are in the server log.
func TestL2TPWithoutFailoverTriesOnlyThePreferredLNS(t *testing.T) {
	lac := newFailoverLAC(t, false, newStubLNS(t, stubSilent), newStubLNS(t, stubAccepting))
	call := lac.dial(t)

	got := call.reason(t)
	assert.Equal(t, SessionReason{
		Code:    ReasonLNSUnreachable,
		Message: "the L2TP session could not be established",
	}, got)
	host, port, err := net.SplitHostPort(lac.preferred.addr)
	require.NoError(t, err)
	assert.NotContains(t, got.Message, host)
	assert.NotContains(t, got.Message, port)

	failed := lac.logs.FilterMessage("L2TP session creation failed").All()
	require.Len(t, failed, 1)
	assert.Equal(t, lac.preferred.addr, failed[0].ContextMap()["lns"], "the server log names the LNS")
	assert.Contains(t, failed[0].ContextMap()["error"], "recv SCCRP", "and says how it failed")

	datagrams, _, _, _ := lac.fallback.counts()
	assert.Zero(t, datagrams, "the other LNS of the group is not a fallback")
	assert.Zero(t, lac.logs.FilterMessage("LNS marked unreachable").Len(), "no hold-down without failover")
}

// The preferred LNS comes back. A session that was placed on the fallback while
// it was away stays where it is -- the LAC never interrupts a session that
// works -- and the next session of a subscriber that has no live session goes
// to the preferred LNS again.
func TestL2TPFailoverReturnsNewSessionsToThePreferredLNSAndMovesNone(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubAccepting))
	lac.patient()
	displaced := lac.dial(t)
	require.Equal(t, lac.fallback.addr, lac.awaitActive(t, 1).ContextMap()["lns"])

	lac.preferred.setMode(stubAccepting)
	time.Sleep(failoverHoldDown + 50*time.Millisecond)

	returned := lac.dialAs(t, lac.otherIdentity(t))
	active := lac.awaitActive(t, 2)
	assert.Equal(t, lac.preferred.addr, active.ContextMap()["lns"])
	assert.EqualValues(t, 0, active.ContextMap()["rank"])
	assert.Equal(t, zapcore.InfoLevel, active.Level)
	assert.Equal(t, 1, lac.logs.FilterMessage("LNS reachable again").Len())

	assert.False(t, displaced.ended(), "the session on the fallback is left alone")
	assert.False(t, returned.ended())
	_, _, _, cdns := lac.fallback.counts()
	assert.Zero(t, cdns, "the LAC did not disconnect it")

	displaced.pair.shutdown()
	assert.Equal(t, ReasonLinkDown, displaced.reason(t).Code)
	assert.False(t, returned.ended(), "one session ending does not touch the other")
}

// A fallback is started only while a whole short set-up still fits into the
// placement limit. The first LNS is tried whatever the clock says, because a
// session that tried nothing has learnt nothing.
func TestMayTryCandidate(t *testing.T) {
	assert.True(t, mayTryCandidate(0, 0, placementReserve), "the first LNS is always tried")
	assert.True(t, mayTryCandidate(0, -time.Second, placementReserve))
	assert.True(t, mayTryCandidate(1, placementLimit, placementReserve))
	assert.True(t, mayTryCandidate(1, placementReserve, placementReserve))
	assert.False(t, mayTryCandidate(1, placementReserve-time.Millisecond, placementReserve))
	assert.False(t, mayTryCandidate(3, 0, placementReserve))
	assert.Less(t, placementLimit, 30*time.Second,
		"the subscriber's pppd gives up on LCP after 30 s, so the search must end sooner")

	const shortSetUp = 7 * time.Second
	assert.GreaterOrEqual(t, placementReserve, shortSetUp, "the reserve holds one short set-up")
	assert.True(t, mayTryCandidate(1, placementLimit-2*shortSetUp-time.Second, placementReserve),
		"a fallback is still started after the first LNS cost an unacknowledged ICRQ and a failed new tunnel")
}

// The limit is what stops the search. With a limit that leaves no reserve after
// the first LNS, the second LNS is never contacted, and the client and the log
// say that one LNS was tried.
func TestL2TPFailoverStartsNoFallbackOnceTheReserveIsGone(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubSilent))
	var control bytes.Buffer

	session, _, release, placed := lac.handler.placeWithFailover(&control, testAddr(),
		failoverGroup, failoverIdentity, time.Second, time.Hour)
	require.False(t, placed)
	require.Nil(t, session)
	require.Nil(t, release, "a placement that failed holds no count to release")
	assert.Zero(t, lac.liveIdentities(), "and it left none behind")

	got, err := ReadSessionReason(&control)
	require.NoError(t, err)
	assert.Equal(t, SessionReason{
		Code:    ReasonLNSUnreachable,
		Message: "no LNS of group grp could be reached (1 tried)",
	}, got)
	datagrams, _, _, _ := lac.fallback.counts()
	assert.Zero(t, datagrams, "the fallback was not started")
	failed := lac.logs.FilterMessage("no LNS of the group could be reached").All()
	require.Len(t, failed, 1)
	assert.EqualValues(t, 1, failed[0].ContextMap()["tried"])
	assert.EqualValues(t, 2, failed[0].ContextMap()["candidates"])
}

// The event that failover is for: the preferred LNS stops while a tunnel to it
// is up. The next call rides that tunnel, gets no acknowledgement, and then
// finds that a new tunnel cannot be set up either. One placement must still
// reach the fallback after those two schedules.
func TestL2TPFailoverReachesTheFallbackWhenALiveTunnelGoesSilent(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubAccepting), newStubLNS(t, stubAccepting))
	lac.patient()
	stranded := lac.dial(t)
	require.Equal(t, lac.preferred.addr, lac.awaitActive(t, 1).ContextMap()["lns"])

	lac.preferred.setMode(stubSilent)
	call := lac.dialAs(t, lac.otherIdentity(t))

	active := lac.awaitActive(t, 2)
	assert.Equal(t, lac.fallback.addr, active.ContextMap()["lns"])
	assert.EqualValues(t, 1, active.ContextMap()["rank"])
	trail := fieldStrings(t, active, "trail")
	require.Len(t, trail, 1, "one LNS failed, in one attempt")
	assert.True(t, strings.HasPrefix(trail[0], lac.preferred.addr+": "))
	assert.Equal(t, 1, lac.logs.FilterMessage("L2TP tunnel was lost during call set-up, trying the LNS again on a new tunnel").Len())
	assert.Equal(t, 1, lac.logs.FilterMessage("LNS marked unreachable").Len())

	stranded.awaitReturn(t)
	assert.False(t, call.ended(), "the session on the fallback is up")
	assert.Equal(t, ReasonLinkDown, call.end(t).Code)
}

// The links of one Multilink bundle are sessions of one identity, and an LNS
// can only bundle the links that end on it. While an identity has a live
// session, its new sessions follow it, also when the preferred LNS is back;
// another identity is not held there; and when the last session of the identity
// has ended, its next one goes to the preferred LNS again.
func TestL2TPFailoverKeepsTheSessionsOfOneIdentityOnOneLNS(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubAccepting))
	lac.patient()
	lac.handler.TunnelManager.HoldDown = time.Millisecond

	awaitLinks := func(n int) {
		t.Helper()
		require.Eventually(t, func() bool { return lac.liveOn(failoverIdentity, lac.fallback) == n },
			5*testTimeout, 5*time.Millisecond, "link %d was never counted on the fallback", n)
	}

	links := []*placedCall{lac.dial(t)}
	first := lac.awaitActive(t, 1)
	require.Equal(t, lac.fallback.addr, first.ContextMap()["lns"])
	assert.Equal(t, false, first.ContextMap()["followsLiveSessions"], "the first link got there by failover")
	awaitLinks(1)
	for n := 2; n <= 3; n++ {
		links = append(links, lac.dial(t))
		active := lac.awaitActive(t, n)
		assert.Equal(t, lac.fallback.addr, active.ContextMap()["lns"], "link %d", n)
		assert.Equal(t, true, active.ContextMap()["followsLiveSessions"], "link %d", n)
		assert.Empty(t, fieldStrings(t, active, "trail"), "link %d did not try the preferred LNS first", n)
		awaitLinks(n)
	}

	lac.preferred.setMode(stubAccepting)

	links = append(links, lac.dial(t))
	fourth := lac.awaitActive(t, 4)
	assert.Equal(t, lac.fallback.addr, fourth.ContextMap()["lns"],
		"a new link goes where the bundle is, and not to the preferred LNS that is back")
	assert.EqualValues(t, 1, fourth.ContextMap()["rank"])
	assert.Empty(t, fieldStrings(t, fourth, "trail"), "nothing failed on the way")
	awaitLinks(4)
	_, tunnelsToPreferred, _, _ := lac.preferred.counts()
	assert.Zero(t, tunnelsToPreferred, "no tunnel was set up to the preferred LNS for it")

	other := lac.otherIdentity(t)
	neighbour := lac.dialAs(t, other)
	fifth := lac.awaitActive(t, 5)
	assert.Equal(t, lac.preferred.addr, fifth.ContextMap()["lns"], "another identity is not held on the fallback")
	assert.EqualValues(t, 0, fifth.ContextMap()["rank"])
	require.Eventually(t, func() bool { return lac.liveOn(other, lac.preferred) == 1 },
		5*testTimeout, 5*time.Millisecond)
	assert.Zero(t, lac.liveOn(other, lac.fallback))

	for _, link := range links {
		assert.Equal(t, ReasonLinkDown, link.end(t).Code)
	}
	assert.Zero(t, lac.liveOn(failoverIdentity, lac.fallback), "every count ends with its session")
	assert.False(t, neighbour.ended(), "no session was moved or ended for it")

	again := lac.dial(t)
	sixth := lac.awaitActive(t, 6)
	assert.Equal(t, lac.preferred.addr, sixth.ContextMap()["lns"],
		"with no live session left, the identity goes to its preferred LNS again")
	assert.Equal(t, ReasonLinkDown, again.end(t).Code)
	assert.Equal(t, ReasonLinkDown, neighbour.end(t).Code)
	assert.Zero(t, lac.liveIdentities())
}

// Two links of one identity are placed in the same moment. The first one is
// still in set-up on the fallback, because the preferred LNS was held down when
// it dialled, and the preferred LNS is reachable again when the second one
// dials. The second link must go where the first one is going: a session counts
// on an LNS from the moment its placement starts an attempt there. If it
// counted only when it is up, the second link would take the preferred LNS, and
// the two links of one Multilink bundle would end on two LNSes.
//
// The fallback says nothing until both links wait on it, and the tunnel to it
// is set up on a schedule of eight seconds with a transmission every two, so
// the steps of the test have seconds to run.
func TestL2TPFailoverCountsASessionFromTheStartOfItsAttempt(t *testing.T) {
	lac := newFailoverLAC(t, true, newStubLNS(t, stubSilent), newStubLNS(t, stubSilent))
	tm := lac.handler.TunnelManager
	tm.HoldDown = time.Minute

	_, err := tm.CreateSessionOn(l2tp.LNSConfig{Address: lac.preferred.addr, Weight: 1}, "marker", "marker")
	require.Error(t, err)
	require.Equal(t, 1, lac.logs.FilterMessage("LNS marked unreachable").Len(), "the preferred LNS is held down")

	tm.ControlRetryBase = 2 * time.Second
	tm.ControlRetryCap = 2 * time.Second
	tm.FastSetupRetries = 3

	first := lac.dial(t)
	require.Eventually(t, func() bool { return lac.liveOn(failoverIdentity, lac.fallback) == 1 },
		5*testTimeout, 5*time.Millisecond, "the first link counts on the fallback while its set-up is in progress")
	assert.Zero(t, lac.liveOn(failoverIdentity, lac.preferred), "and not on the LNS that was passed over")

	lac.preferred.setMode(stubAccepting)
	probe, err := tm.CreateSession(lac.preferred.addr, "", "probe", "probe")
	require.NoError(t, err, "the preferred LNS is reachable again")
	t.Cleanup(probe.Close)
	require.Equal(t, 1, lac.logs.FilterMessage("LNS reachable again").Len(), "and its mark is gone")

	second := lac.dial(t)
	require.Eventually(t, func() bool { return lac.liveOn(failoverIdentity, lac.fallback) == 2 },
		5*testTimeout, 5*time.Millisecond, "the second link follows the first one to the fallback")
	assert.Zero(t, lac.liveOn(failoverIdentity, lac.preferred))

	lac.fallback.setMode(stubAccepting)
	for n := 1; n <= 2; n++ {
		active := lac.awaitActive(t, n)
		assert.Equal(t, lac.fallback.addr, active.ContextMap()["lns"], "link %d", n)
		assert.EqualValues(t, 1, active.ContextMap()["rank"], "link %d", n)
	}
	assert.Equal(t, 2, lac.liveOn(failoverIdentity, lac.fallback), "the count stays with the sessions that are up")

	assert.Equal(t, ReasonLinkDown, first.end(t).Code)
	assert.Equal(t, ReasonLinkDown, second.end(t).Code)
	assert.Zero(t, lac.liveOn(failoverIdentity, lac.fallback), "and ends with them")
}

// A mark applies to the LNS that carries the live sessions of an identity as it
// does to any other: while it stands, the new session passes that LNS over and
// goes on in the candidate order.
func TestL2TPFailoverHoldDownAppliesToTheLNSOfTheLiveSessions(t *testing.T) {
	preferred, fallback := newStubLNS(t, stubAccepting), newStubLNS(t, stubAccepting)
	lac := newFailoverLAC(t, true, preferred, fallback)
	lns := l2tp.LNSConfig{Address: fallback.addr, Weight: 1}
	for range 2 {
		t.Cleanup(lac.handler.trackLive(failoverGroup, failoverIdentity, lns))
	}

	candidates, ok := lac.handler.LoadBalancer.Candidates(failoverGroup, failoverIdentity)
	require.True(t, ok)
	requireFallbackFirst := func() {
		t.Helper()
		order, home, found := lac.handler.placementOrder(failoverGroup, failoverIdentity, candidates)
		require.True(t, found)
		require.Equal(t, 1, home)
		require.Equal(t, []int{1, 0}, order, "the LNS of the live sessions first, then the candidate order without it")
	}
	requireFallbackFirst()

	fallback.setMode(stubSilent)
	lac.patient()
	lac.handler.TunnelManager.HoldDown = time.Minute
	first := lac.dial(t)
	placed := lac.awaitActive(t, 1)
	require.Equal(t, lac.preferred.addr, placed.ContextMap()["lns"])
	assert.EqualValues(t, 0, placed.ContextMap()["rank"])
	assert.Equal(t, zapcore.WarnLevel, placed.Level,
		"a session that is not on the LNS of the live sessions of its identity is worth a warning")
	assert.Equal(t, false, placed.ContextMap()["followsLiveSessions"])
	assert.Equal(t, fallback.addr, placed.ContextMap()["liveSessionsLNS"])
	require.Len(t, fieldStrings(t, placed, "trail"), 1, "the LNS of the live sessions failed first")
	require.Equal(t, 1, lac.logs.FilterMessage("LNS marked unreachable").Len())

	const failedSetUp = 3
	require.Eventually(t, func() bool {
		datagrams, _, _, _ := fallback.counts()
		return datagrams >= failedSetUp
	}, 5*testTimeout, 5*time.Millisecond, "the SCCRQ, its retransmission and the StopCCN of the failed set-up")
	sent, _, _, _ := fallback.counts()
	require.Eventually(t, func() bool { return lac.liveOn(failoverIdentity, lac.preferred) == 1 },
		5*testTimeout, 5*time.Millisecond)
	requireFallbackFirst()
	second := lac.dial(t)
	require.Equal(t, lac.preferred.addr, lac.awaitActive(t, 2).ContextMap()["lns"])
	now, _, _, _ := fallback.counts()
	assert.Equal(t, sent, now, "nothing is sent to the held-down LNS, although the identity has a session counted there")

	assert.Equal(t, ReasonLinkDown, first.end(t).Code)
	assert.Equal(t, ReasonLinkDown, second.end(t).Code)
}

// The count of live sessions: which LNS it selects, and that it is kept only
// where it has a use.
func TestLiveSessionCountSelectsTheLNSWithMostSessions(t *testing.T) {
	a := l2tp.LNSConfig{Address: "192.0.2.1:1701"}
	b := l2tp.LNSConfig{Address: "192.0.2.2:1701"}
	c := l2tp.LNSConfig{Address: "192.0.2.3:1701"}
	candidates := []l2tp.LNSConfig{a, b, c}
	h := &L2TPPPPHandler{Failover: map[string]bool{"with": true}}
	orderOf := func(group, id string) ([]int, bool) {
		order, _, found := h.placementOrder(group, id, candidates)
		return order, found
	}

	order, found := orderOf("with", "alice")
	assert.False(t, found)
	assert.Equal(t, []int{0, 1, 2}, order, "no live session: the candidate order")

	releaseC := h.trackLive("with", "alice", c)
	releaseB := h.trackLive("with", "alice", b)
	order, found = orderOf("with", "alice")
	assert.True(t, found)
	assert.Equal(t, []int{1, 0, 2}, order, "of two LNSes with the same count, the one earlier in the candidate order")

	releaseC2 := h.trackLive("with", "alice", c)
	order, _ = orderOf("with", "alice")
	assert.Equal(t, []int{2, 0, 1}, order, "the LNS with most live sessions comes first")

	order, found = orderOf("with", "bob")
	assert.False(t, found, "the count belongs to one identity")
	assert.Equal(t, []int{0, 1, 2}, order)

	releaseC()
	releaseC2()
	order, _ = orderOf("with", "alice")
	assert.Equal(t, []int{1, 0, 2}, order)
	releaseB()
	assert.Empty(t, h.live, "the last release leaves nothing behind")

	h.trackLive("without", "alice", a)()
	keep := h.trackLive("without", "alice", a)
	assert.Empty(t, h.live, "a group without failover keeps no counts")
	keep()
	keepEmpty := h.trackLive("with", "", a)
	assert.Empty(t, h.live, "an empty identity has no affinity and is not counted")
	keepEmpty()

	func() {
		defer func() { _ = recover() }()
		defer h.trackLive("with", "alice", a)()
		require.Len(t, h.live, 1)
		panic("the relay failed")
	}()
	assert.Empty(t, h.live, "a relay that panics still releases its count")
}

// A session of a group without failover is placed and counted nowhere.
func TestL2TPWithoutFailoverKeepsNoCountOfLiveSessions(t *testing.T) {
	lac := newFailoverLAC(t, false, newStubLNS(t, stubAccepting), newStubLNS(t, stubAccepting))
	lac.patient()
	call := lac.dial(t)
	require.Equal(t, lac.preferred.addr, lac.awaitActive(t, 1).ContextMap()["lns"])
	assert.Zero(t, lac.liveIdentities())
	assert.Equal(t, ReasonLinkDown, call.end(t).Code)
	assert.Zero(t, lac.liveIdentities())
}

// The reason for a refused call is never empty, even when the LNS sent no text.
func TestReasonCallRefused(t *testing.T) {
	assert.Equal(t, SessionReason{Code: ReasonLNSDisconnected, Result: 2, Error: 4, Message: "try later"},
		reasonCallRefused(2, 4, "try later"))
	assert.Equal(t, SessionReason{Code: ReasonNoLNS, Result: 5, Message: "the LNS refused the call"},
		reasonCallRefused(5, 0, ""))
	assert.Equal(t, SessionReason{Code: ReasonLNSDisconnected, Message: "the LNS refused the call"},
		reasonCallRefused(0, 0, ""))
}
