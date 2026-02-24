package l2tp

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// What the tunnel manager knows about an LNS, and what it does with it.
//
// A session that has a fallback needs three things from the manager: one
// handshake for any number of callers, a quick no for an LNS that just failed,
// and the difference between an LNS that cannot be reached and one that
// answered. Each test here takes one event a LAC sees in service and checks
// what it leaves behind: a mark, a closed tunnel, or nothing.

const (
	markedUnreachable = "LNS marked unreachable"
	reachableAgain    = "LNS reachable again"
)

// newObservedManager returns a manager with a control schedule short enough to
// let an LNS that says nothing be given up in well under a second, and long
// enough for one that answers on the loopback interface to never time out.
func newObservedManager(t *testing.T) (*TunnelManager, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.InfoLevel)
	m := NewTunnelManager("test-lac", 0, zap.New(core))
	m.ControlRetryBase = 20 * time.Millisecond
	m.ControlRetryCap = 80 * time.Millisecond
	t.Cleanup(func() { _ = m.Close() })
	return m, logs
}

func configOf(lns *udpLNS) LNSConfig {
	return LNSConfig{Address: lns.addr, Weight: 1}
}

func isHeldDown(err error) bool {
	var held *HeldDownError
	return errors.As(err, &held)
}

// patientSchedule gives every tunnel that the manager sets up from now on a
// schedule of seconds. A test calls it before a call that must succeed, so that
// a reply from the LNS which is some milliseconds late causes no retransmission
// and no failure. Tunnels that are already up keep their schedule.
func patientSchedule(m *TunnelManager) {
	m.ControlRetryBase = 2 * time.Second
	m.ControlRetryCap = 4 * time.Second
}

// Fifty subscribers redial together when an LNS dies, and each of them asking
// the dead LNS for itself is fifty sockets and fifty retransmission schedules.
// They must share one: the same SCCRQ, sent as often as one caller would have
// sent it, and one result for all.
func TestParallelCallsToASilentLNSShareOneHandshake(t *testing.T) {
	lns := newUDPLNS(t)
	lns.set(func(l *udpLNS) { l.silent = true })
	m, logs := newObservedManager(t)
	m.SetFastSetup([]LNSConfig{configOf(lns)})

	const callers = 50
	errs := make(chan error, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	held := 0
	for err := range errs {
		require.Error(t, err)
		if isHeldDown(err) {
			held++
			continue
		}
		assert.ErrorContains(t, err, "establish tunnel to "+lns.addr)
	}
	assert.Less(t, held, callers, "the callers that waited for the handshake get its error")

	require.Eventually(t, func() bool { return lns.sccrqTransmissionCount() == fastSetupRetries+1 },
		waitFor, 5*time.Millisecond, "one SCCRQ and its retransmissions, for all the callers together")
	assert.Never(t, func() bool { return lns.sccrqTransmissionCount() != fastSetupRetries+1 },
		waitNot, 5*time.Millisecond, "and nothing after them")
	assert.Equal(t, 0, tunnelCount(m))
	assert.Equal(t, 1, logs.FilterMessage(markedUnreachable).Len(),
		"one failed handshake is one mark and one log line, however many callers saw it")
}

// The same fifty against an LNS that answers get one tunnel. Nothing is built
// to be thrown away, so the LNS never sees a StopCCN.
func TestParallelCallsToALiveLNSShareOneTunnel(t *testing.T) {
	lns := newUDPLNS(t)
	m := newTestManager(t)

	const callers = 50
	type result struct {
		s   *Session
		err error
	}
	results := make(chan result, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
			results <- result{s, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var tun *Tunnel
	ids := map[uint16]bool{}
	for r := range results {
		require.NoError(t, r.err)
		if tun == nil {
			tun = r.s.tunnel
		}
		assert.Same(t, tun, r.s.tunnel, "every call rides the one tunnel")
		ids[r.s.localSessionID] = true
	}
	assert.Len(t, ids, callers, "each call has a session ID of its own")
	assert.Equal(t, callers, tun.SessionCount())
	assert.Equal(t, 1, tunnelCount(m))
	sccrqs, stopCCNs, _ := lns.counts()
	assert.Equal(t, 1, sccrqs)
	assert.Equal(t, 0, stopCCNs)
	assert.Equal(t, callers, lns.icrqCount())
}

// The life of a mark: set by a handshake that failed, honoured without a packet
// while it stands, tested again when it has run out, and removed by the first
// tunnel that comes up.
func TestSilentLNSIsHeldDownThenTestedAgainThenCleared(t *testing.T) {
	lns := newUDPLNS(t)
	lns.set(func(l *udpLNS) { l.silent = true })
	m, logs := newObservedManager(t)
	m.HoldDown = 300 * time.Millisecond
	m.FastSetupRetries = 1
	m.SetFastSetup([]LNSConfig{configOf(lns)})
	const perHandshake = 2

	_, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.Error(t, err)
	require.False(t, isHeldDown(err), "the first caller is the one that finds out")
	require.Eventually(t, func() bool { return lns.sccrqTransmissionCount() == perHandshake },
		waitFor, 5*time.Millisecond)
	require.Equal(t, 1, logs.FilterMessage(markedUnreachable).Len())

	_, err = m.CreateSessionOn(configOf(lns), "bob", "bob")
	var held *HeldDownError
	require.ErrorAs(t, err, &held, "the next caller is told at once")
	assert.Equal(t, lns.addr, held.LNS)
	assert.Contains(t, held.Cause, "establish tunnel to "+lns.addr, "with the failure that set the mark")
	assert.True(t, held.Until.After(time.Now()))
	assert.Never(t, func() bool { return lns.sccrqTransmissionCount() != perHandshake },
		waitNot, 5*time.Millisecond, "and nothing is sent to the LNS for it")

	require.Eventually(t, func() bool {
		_, err := m.CreateSessionOn(configOf(lns), "carol", "carol")
		return err != nil && !isHeldDown(err)
	}, waitFor, 10*time.Millisecond, "when the hold-down has run out, one session tests the LNS again")
	require.Eventually(t, func() bool { return lns.sccrqTransmissionCount() == 2*perHandshake },
		waitFor, 5*time.Millisecond)
	assert.Equal(t, 2, logs.FilterMessage(markedUnreachable).Len(), "a failed test renews the mark")

	lns.set(func(l *udpLNS) { l.silent = false })
	patientSchedule(m)
	var s *Session
	require.Eventually(t, func() bool {
		var err error
		s, err = m.CreateSessionOn(configOf(lns), "dave", "dave")
		return err == nil
	}, waitFor, 10*time.Millisecond, "an LNS that is back takes the first session after the hold-down")
	t.Cleanup(s.Close)
	recovered := logs.FilterMessage(reachableAgain).All()
	require.Len(t, recovered, 1)
	assert.Equal(t, lns.addr, recovered[0].ContextMap()["lns"])

	next, err := m.CreateSessionOn(configOf(lns), "erin", "erin")
	require.NoError(t, err, "and nothing is left of the mark")
	t.Cleanup(next.Close)
	assert.Same(t, s.tunnel, next.tunnel)
}

// A group without failover has nowhere else to go, so its sessions always try
// their LNS: a mark set for the callers that do have a fallback does not turn
// them away.
func TestCreateSessionIgnoresTheHoldDown(t *testing.T) {
	lns := newUDPLNS(t)
	lns.set(func(l *udpLNS) { l.silent = true })
	m, _ := newObservedManager(t)
	m.HoldDown = time.Minute
	m.FastSetupRetries = 1
	m.SetFastSetup([]LNSConfig{configOf(lns)})

	_, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.Error(t, err)
	_, err = m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.True(t, isHeldDown(err))
	require.Eventually(t, func() bool { return lns.sccrqTransmissionCount() == 2 }, waitFor, 5*time.Millisecond)

	_, err = m.CreateSession(lns.addr, "", "bob", "bob")
	require.Error(t, err)
	assert.False(t, isHeldDown(err))
	assert.Eventually(t, func() bool { return lns.sccrqTransmissionCount() == 4 }, waitFor, 5*time.Millisecond,
		"the LNS was asked again")

	lns.set(func(l *udpLNS) { l.silent = false })
	patientSchedule(m)
	s, err := m.CreateSession(lns.addr, "", "bob", "bob")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	next, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.NoError(t, err, "a tunnel that came up ends the hold-down, whoever asked for it")
	t.Cleanup(next.Close)
}

// The short budget belongs to the LNS that has a fallback. An LNS that is the
// only one of its group keeps the full schedule: giving up on it early gains
// its subscribers nothing.
func TestSetFastSetupShortensTheScheduleOfThatLNSOnly(t *testing.T) {
	withFallback := newUDPLNS(t)
	alone := newUDPLNS(t)
	for _, lns := range []*udpLNS{withFallback, alone} {
		lns.set(func(l *udpLNS) { l.silent = true })
	}
	m, _ := newObservedManager(t)
	m.ControlRetryBase = 2 * time.Millisecond
	m.ControlRetryCap = 5 * time.Millisecond
	m.SetFastSetup([]LNSConfig{configOf(withFallback)})

	_, err := m.CreateSession(withFallback.addr, "", "alice", "alice")
	require.Error(t, err)
	_, err = m.CreateSession(alone.addr, "", "alice", "alice")
	require.Error(t, err)

	assert.Eventually(t, func() bool { return withFallback.sccrqTransmissionCount() == fastSetupRetries+1 },
		waitFor, 5*time.Millisecond)
	assert.Eventually(t, func() bool { return alone.sccrqTransmissionCount() == maxCtrlRetries+1 },
		waitFor, 5*time.Millisecond)
	assert.Never(t, func() bool {
		return withFallback.sccrqTransmissionCount() != fastSetupRetries+1 ||
			alone.sccrqTransmissionCount() != maxCtrlRetries+1
	}, waitNot, 5*time.Millisecond)
}

// The short budget lowers the count of the messages that a subscriber waits
// for, and no other: the count that delivers a HELLO or a CDN stays the full
// one on a tunnel to an LNS that has a fallback, so that a HELLO or a CDN costs
// a tunnel its sessions only after the whole schedule. An ICRQ or an ICCN that
// is the first message the LNS has not acknowledged still clears the tunnel
// after the count of the calls.
func TestTheShortBudgetLeavesTheCountOfHelloAndCDNFull(t *testing.T) {
	withFallback := newUDPLNS(t)
	alone := newUDPLNS(t)
	m, _ := newObservedManager(t)
	patientSchedule(m)
	m.SetFastSetup([]LNSConfig{configOf(withFallback)})

	short, err := m.CreateSessionOn(configOf(withFallback), "alice", "alice")
	require.NoError(t, err)
	t.Cleanup(short.Close)
	full, err := m.CreateSession(alone.addr, "", "alice", "alice")
	require.NoError(t, err)
	t.Cleanup(full.Close)

	assert.Equal(t, fastSetupRetries, short.tunnel.ctrlRetries, "the calls of an LNS that has a fallback give up early")
	assert.Equal(t, maxCtrlRetries, short.tunnel.keepRetries, "its HELLO and CDN do not")
	assert.Equal(t, maxCtrlRetries, full.tunnel.ctrlRetries)
	assert.Equal(t, maxCtrlRetries, full.tunnel.keepRetries)
}

// A control connection on which the LNS takes no further message can still
// carry the data of its sessions. The next call finds that out: its ICRQ is not
// acknowledged, the tunnel is cleared with everything on it, and the call is
// placed on a new tunnel to the same LNS -- which was reachable all along, so
// nothing marks it.
//
// The two tunnels are set up on a schedule of seconds, because the two calls
// must succeed. Only the tunnel that is to be given up gets the short schedule,
// after its call is up.
func TestUnacknowledgedICRQClearsTheTunnelAndTheCallMovesToANewOne(t *testing.T) {
	lns := newUDPLNS(t)
	m, logs := newObservedManager(t)
	patientSchedule(m)

	stranded, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.NoError(t, err)
	old := stranded.tunnel
	fastRetries(old)
	lns.breakControlConnections()

	s, err := m.CreateSessionOn(configOf(lns), "bob", "bob")
	require.NoError(t, err, "the call must end up on a working tunnel")
	t.Cleanup(s.Close)

	assert.NotSame(t, old, s.tunnel)
	assert.False(t, old.Alive(), "the tunnel that took no ICRQ is cleared")
	assert.True(t, sessionIsClosed(stranded), "and its sessions with it (RFC 2661 s5.8)")
	assert.True(t, s.tunnel.Alive())
	assert.Equal(t, 1, tunnelCount(m))
	assert.Zero(t, logs.FilterMessage(markedUnreachable).Len(),
		"losing an old control connection says nothing about a new SCCRQ")
}

// An LNS that acknowledges the ICRQ and then sits on it has a control
// connection that works. The call fails, the other sessions stay, and the LNS
// is not marked.
//
// The tunnel is set up on a schedule of seconds and then gets a schedule of two
// seconds in all, so the acknowledgement of the ICRQ has that long to arrive.
func TestAcknowledgedICRQWithoutAnAnswerLeavesTheTunnelAndSetsNoMark(t *testing.T) {
	lns := newUDPLNS(t)
	m, logs := newObservedManager(t)
	patientSchedule(m)

	established, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.NoError(t, err)
	t.Cleanup(established.Close)
	slowSchedule(established.tunnel)

	lns.set(func(l *udpLNS) { l.ackICRQsOnly = true })
	_, err = m.CreateSessionOn(configOf(lns), "bob", "bob")
	require.Error(t, err)
	assert.ErrorIs(t, err, errControlTimeout)
	assert.True(t, established.tunnel.Alive())
	assert.False(t, sessionIsClosed(established))
	assert.Equal(t, 1, established.tunnel.SessionCount())

	lns.set(func(l *udpLNS) { l.ackICRQsOnly = false })
	next, err := m.CreateSessionOn(configOf(lns), "bob", "bob")
	require.NoError(t, err, "the LNS is not held down")
	t.Cleanup(next.Close)
	assert.Same(t, established.tunnel, next.tunnel)
	assert.Zero(t, logs.FilterMessage(markedUnreachable).Len())
}

// The same failure on a tunnel that carries nothing else leaves a control
// connection that no session will ever close, so the manager closes it.
//
// Each step of the schedule is 300 ms, so the acknowledgement of the ICRQ has
// 1.8 s to arrive before the call gives up.
func TestAFailedCallClosesATunnelItLeftEmpty(t *testing.T) {
	lns := newUDPLNS(t)
	lns.set(func(l *udpLNS) { l.ackICRQsOnly = true })
	m, logs := newObservedManager(t)
	m.ControlRetryBase = 300 * time.Millisecond
	m.ControlRetryCap = 300 * time.Millisecond

	_, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.Error(t, err)
	assert.ErrorIs(t, err, errControlTimeout)
	assert.Equal(t, 0, tunnelCount(m))
	assert.Eventually(t, func() bool {
		_, stopCCNs, _ := lns.counts()
		return stopCCNs == 1
	}, waitFor, 5*time.Millisecond)
	assert.Zero(t, logs.FilterMessage(markedUnreachable).Len(),
		"the tunnel came up and the ICRQ was acknowledged: the LNS is reachable")
}

// A CDN in answer to the ICRQ is a verdict from an LNS that is plainly there.
// The caller gets it whole, and the LNS is not marked: the next subscriber may
// be one it accepts.
func TestARefusedCallCarriesTheResultCodeAndSetsNoMark(t *testing.T) {
	lns := newUDPLNS(t)
	lns.set(func(l *udpLNS) { l.refuseCalls = true })
	m, logs := newObservedManager(t)
	patientSchedule(m)

	_, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	var refused *CallRefusedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, uint16(2), refused.Result)
	assert.Equal(t, uint16(0), refused.Code)
	assert.Equal(t, "no capacity", refused.Message)
	assert.Equal(t, 0, tunnelCount(m), "a tunnel with no session left is closed")

	lns.set(func(l *udpLNS) { l.refuseCalls = false })
	s, err := m.CreateSessionOn(configOf(lns), "bob", "bob")
	require.NoError(t, err, "the LNS is not held down")
	t.Cleanup(s.Close)
	assert.Zero(t, logs.FilterMessage(markedUnreachable).Len())
}

// An operator who clears the tunnels on the LNS, or an LNS that restarts, ends
// every session with a StopCCN and takes a new SCCRQ a moment later. That is
// not an LNS that cannot be reached, and the sessions must come straight back
// to it.
func TestAStopCCNFromTheLNSSetsNoMark(t *testing.T) {
	lns := newUDPLNS(t)
	m, logs := newObservedManager(t)
	patientSchedule(m)

	first, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.NoError(t, err)
	old := first.tunnel
	lns.stopEveryTunnel()
	require.Eventually(t, func() bool { return !old.Alive() && sessionIsClosed(first) },
		waitFor, 5*time.Millisecond)
	require.Eventually(t, func() bool { return tunnelCount(m) == 0 }, waitFor, 5*time.Millisecond)

	again, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.NoError(t, err, "the redial goes to the same LNS at once")
	t.Cleanup(again.Close)
	assert.NotSame(t, old, again.tunnel)
	assert.Zero(t, logs.FilterMessage(markedUnreachable).Len())
}

// Calls that are set up together on one tunnel each wait for the
// acknowledgement of their own ICCN. The Ns a call waits on is the one its
// message carried, so acknowledging the first ICCN completes the first call and
// leaves the second waiting.
func TestConcurrentCallsEachWaitForTheirOwnICCN(t *testing.T) {
	tun, f := establishTunnel(t, 0)

	type result struct {
		s   *Session
		err error
	}
	done := map[uint16]chan result{}
	var order []uint16
	var icrqNs []uint16
	for i := range 2 {
		ch := make(chan result, 1)
		go func() {
			s, err := tun.CreateSession(testSubscriber, "5551234")
			ch <- result{s, err}
		}()
		icrq := f.mustNextControl(MsgTypeICRQ)
		sid, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
		require.NoError(t, err)
		done[sid] = ch
		order = append(order, sid)
		icrqNs = append(icrqNs, icrq.hdr.Ns)
		if i > 0 {
			assert.Equal(t, icrqNs[i-1]+1, icrq.hdr.Ns, "each ICRQ takes the next Ns")
		}
	}

	var iccnNs []uint16
	for i, sid := range order {
		f.send(icrqNs[len(icrqNs)-1]+1, sid, buildICRP(0x0700+uint16(i)))
		iccn := f.mustNextControl(MsgTypeICCN)
		assert.Equal(t, 0x0700+uint16(i), iccn.hdr.Session)
		iccnNs = append(iccnNs, iccn.hdr.Ns)
	}
	require.Equal(t, iccnNs[0]+1, iccnNs[1])

	f.sendZLB(iccnNs[0] + 1)
	select {
	case r := <-done[order[0]]:
		require.NoError(t, r.err, "the call whose ICCN was acknowledged is up")
	case <-time.After(waitFor):
		t.Fatal("the first call did not complete on the acknowledgement of its own ICCN")
	}
	select {
	case <-done[order[1]]:
		t.Fatal("the second call completed on the acknowledgement of the first call's ICCN")
	case <-time.After(waitNot):
	}

	f.sendZLB(iccnNs[1] + 1)
	select {
	case r := <-done[order[1]]:
		require.NoError(t, r.err)
	case <-time.After(waitFor):
		t.Fatal("the second call did not complete on the acknowledgement of its own ICCN")
	}
	assert.Equal(t, 2, tun.SessionCount())
}

// The first transmission of a set-up message leaves in the order its Ns was
// issued, however many calls are being set up at once. A strict LNS discards a
// message that arrives ahead of an earlier Ns, and the call then waits for a
// retransmission it should never have needed.
func TestConcurrentICRQsLeaveInNsOrder(t *testing.T) {
	tun, f := establishTunnel(t, 0)

	const calls = 16
	start := make(chan struct{})
	for range calls {
		go func() {
			<-start
			_, _ = tun.CreateSession(testSubscriber, "5551234")
		}()
	}
	close(start)

	first := f.mustNextControl(MsgTypeICRQ)
	for i := 1; i < calls; i++ {
		next := f.mustNextControl(MsgTypeICRQ)
		assert.Equal(t, first.hdr.Ns+uint16(i), next.hdr.Ns, "ICRQ %d reached the wire out of order", i)
	}
}
