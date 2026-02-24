package l2tp

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// Reliable delivery of the messages a running tunnel sends, and when a message
// that is never acknowledged costs the tunnel.
//
// RFC 2661 s5.8 clears a control connection whose peer acknowledges nothing
// through a whole retransmission schedule. That rule is safe only when every
// message that takes an Ns is retransmitted: one HELLO or CDN that is sent one
// time and lost leaves a gap that a strict LNS never gets past. So the tests
// here check two things. HELLO and CDN are delivered like the set-up messages,
// and a tunnel is cleared only when the peer's Nr stood still.

const clearedText = "control connection lost"

// controlPackets reads what the LAC sends until it is silent and returns the
// control messages that are not ZLBs.
func controlPackets(f *fakeLNS) []lnsPacket {
	var out []lnsPacket
	for {
		p, ok := f.nextPacket(waitNot)
		if !ok {
			return out
		}
		if p.zlb || p.off < 0 || !p.hdr.IsControl {
			continue
		}
		out = append(out, p)
	}
}

// awaitControl returns the next control message of the wanted type that the LAC
// sends, and the control messages of other types that came before it. ZLBs are
// left out. It is for a test in which copies of an earlier message can be on
// the wire when the wanted one is sent.
func awaitControl(t *testing.T, f *fakeLNS, want uint16) (lnsPacket, []lnsPacket) {
	t.Helper()
	var before []lnsPacket
	deadline := time.Now().Add(slowScheduleWait)
	for {
		p, ok := f.nextPacket(time.Until(deadline))
		require.True(t, ok, "timed out waiting for control message type %d", want)
		if p.zlb || p.off < 0 || !p.hdr.IsControl {
			continue
		}
		if p.msgType(t) == want {
			return p, before
		}
		before = append(before, p)
	}
}

// patientKeepRetries is a count for retransmitUntilAcked that keeps a message
// in retransmission for half a minute on a schedule of one second. A test that
// must acknowledge such a message sets it, so that the tunnel is not cleared
// when the test is late.
const patientKeepRetries = 30

func countOfType(t *testing.T, packets []lnsPacket, msgType uint16) int {
	t.Helper()
	n := 0
	for _, p := range packets {
		if p.msgType(t) == msgType {
			n++
		}
	}
	return n
}

// Every sender gets back the Ns that is in the packet it wrote, and the packets
// reach the socket in Ns order. A call waits for the acknowledgement of the Ns
// it is given, so that Ns must be the one of its own message, however many
// calls send at the same time.
func TestSendFirstControlReturnsTheNsOfThePacketItWrote(t *testing.T) {
	conn := &timeoutConn{}
	tun := newTunnel(conn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	tun.remoteTunnelID = lnsTunnelID

	const senders = 64
	type sent struct {
		pkt []byte
		ns  uint16
		err error
	}
	results := make(chan sent, senders)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
			results <- sent{pkt, ns, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	returned := map[uint16]bool{}
	for r := range results {
		require.NoError(t, r.err)
		hdr, _, err := DecodeHeader(r.pkt)
		require.NoError(t, err)
		assert.Equal(t, hdr.Ns, r.ns, "the Ns to wait on is the Ns of the packet")
		assert.False(t, returned[r.ns], "Ns %d was given to two senders", r.ns)
		returned[r.ns] = true
	}
	assert.Len(t, returned, senders)

	wire := conn.sent()
	require.Len(t, wire, senders)
	for i, pkt := range wire {
		hdr, _, err := DecodeHeader(pkt)
		require.NoError(t, err)
		assert.Equal(t, uint16(i), hdr.Ns, "packet %d reached the socket out of Ns order", i)
	}
}

// A HELLO that the LNS never acknowledges is sent again on the control
// schedule, byte for byte, and then the control connection is given up: the LNS
// gets one StopCCN and the tunnel is cleared with its sessions.
func TestAnUnacknowledgedHelloIsRetransmittedAndThenClearsTheTunnel(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	s := establishSession(t, tun, f)
	fastRetries(tun)

	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- tun.retransmitUntilAcked("HELLO", pkt, ns) }()

	first := f.mustNextControl(MsgTypeHello)
	assert.Equal(t, ns, first.hdr.Ns)
	for range tun.keepRetries {
		again := f.mustNextControl(MsgTypeHello)
		assert.Equal(t, first.raw, again.raw, "a HELLO retransmission is byte-identical")
	}
	stop := f.mustNextControl(MsgTypeStopCCN)
	_, _, text := parseResultCode(stop.avps)
	assert.Equal(t, clearedText, text)

	select {
	case err := <-done:
		assert.ErrorIs(t, err, errTunnelClosed)
	case <-time.After(waitFor):
		t.Fatal("the retransmission of the HELLO did not end")
	}
	assert.False(t, tun.Alive())
	requireSessionGone(t, tun, s, 0)
}

// The acknowledgement ends the retransmission and costs nothing.
func TestAnAcknowledgedHelloEndsItsRetransmission(t *testing.T) {
	tun, f := establishTunnel(t, 0)

	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- tun.retransmitUntilAcked("HELLO", pkt, ns) }()

	hello := f.mustNextControl(MsgTypeHello)
	f.sendZLB(hello.hdr.Ns + 1)

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(slowScheduleWait):
		t.Fatal("the acknowledgement did not end the retransmission")
	}
	assert.True(t, tun.Alive())
}

// The HELLO loop delivers each HELLO in this way. A HELLO that the LNS does not
// acknowledge is sent again with the same Ns, and the next HELLO takes the next
// Ns only after the acknowledgement.
//
// The interval and the first step of the schedule are one second each, so each
// packet that the test waits for has a second of margin, and so has the read
// deadline of the tunnel, which is three intervals.
func TestHelloLoopRetransmitsAnUnacknowledgedHello(t *testing.T) {
	tun, f := establishTunnel(t, time.Second)

	hello := f.mustNextControl(MsgTypeHello)
	again := f.mustNextControl(MsgTypeHello)
	assert.Equal(t, hello.raw, again.raw, "a HELLO retransmission is byte-identical")
	f.sendZLB(hello.hdr.Ns + 1)

	next := f.mustNextControl(MsgTypeHello)
	assert.Equal(t, hello.hdr.Ns+1, next.hdr.Ns, "the next HELLO takes the next Ns")
	assert.True(t, tun.Alive())
}

// A tunnel that closes ends the retransmission at once, whatever is left of the
// schedule.
func TestRetransmissionEndsAtOnceWhenTheTunnelCloses(t *testing.T) {
	tun, f := establishTunnel(t, 0)

	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- tun.retransmitUntilAcked("HELLO", pkt, ns) }()
	f.mustNextControl(MsgTypeHello)

	tun.Close()
	select {
	case err := <-done:
		assert.ErrorIs(t, err, errTunnelClosed)
	case <-time.After(waitFor):
		t.Fatal("the retransmission outlived its tunnel")
	}
}

// The schedule of a message ends while the LNS still acknowledges the messages
// before it. The control connection works, so the tunnel stays and the message
// starts a new schedule, on which it is then acknowledged.
//
// The schedule has three transmissions, one second apart. The LNS acknowledges
// the earlier message when the second transmission has arrived, which is two
// seconds before the schedule ends, and the fourth transmission is the first
// one of the new schedule.
func TestRetransmissionStartsANewScheduleWhileThePeerAcknowledgesOtherMessages(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	slowSchedule(tun)
	tun.keepRetries = 2

	_, earlierNs, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	require.Equal(t, earlierNs+1, ns)
	done := make(chan error, 1)
	go func() { done <- tun.retransmitUntilAcked("HELLO", pkt, ns) }()

	copies := 0
	awaitCopies := func(want int) {
		t.Helper()
		deadline := time.Now().Add(slowScheduleWait)
		for copies < want {
			p, ok := f.nextPacket(time.Until(deadline))
			require.True(t, ok, "transmission %d of the message did not arrive", want)
			if !p.zlb && p.off >= 0 && p.hdr.IsControl && p.hdr.Ns == ns {
				copies++
			}
		}
	}
	awaitCopies(2)
	f.sendZLB(earlierNs + 1)
	awaitCopies(4)
	assert.True(t, tun.Alive(), "a peer whose Nr moved has a control connection that works")

	f.sendZLB(ns + 1)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(slowScheduleWait):
		t.Fatal("the acknowledgement did not end the retransmission")
	}
	assert.True(t, tun.Alive())
}

// Close of a session returns with the CDN sent and does not wait for the LNS.
// The CDN is then sent again until the LNS acknowledges it, and no more after
// that. The other call on the tunnel is not touched.
func TestSessionCloseRetransmitsTheCDNUntilItIsAcknowledged(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	first := establishSessionAs(t, tun, f, 0x4242)
	second := establishSessionAs(t, tun, f, 0x4343)
	tun.ctrlBase = 500 * time.Millisecond
	tun.ctrlCap = 500 * time.Millisecond
	tun.keepRetries = 8

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		first.Close()
	}()
	select {
	case <-closed:
	case <-time.After(waitFor):
		t.Fatal("Close waited for the acknowledgement of its CDN")
	}

	cdn := f.mustNextControl(MsgTypeCDN)
	again := f.mustNextControl(MsgTypeCDN)
	assert.Equal(t, cdn.raw, again.raw, "a CDN retransmission is byte-identical")
	f.sendZLB(cdn.hdr.Ns + 1)

	quiet := false
	for range 4 {
		if _, more := f.nextPacket(3 * tun.ctrlBase); !more {
			quiet = true
			break
		}
	}
	assert.True(t, quiet, "an acknowledged CDN is not sent again")
	assert.True(t, tun.Alive())
	assert.False(t, sessionIsClosed(second))
	assert.Equal(t, 1, tun.SessionCount())
}

// A CDN that the LNS never acknowledges is the same evidence as any other
// message: the control connection is lost, and the tunnel is cleared.
func TestAnUnacknowledgedCDNClearsTheTunnel(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	first := establishSessionAs(t, tun, f, 0x4242)
	second := establishSessionAs(t, tun, f, 0x4343)
	fastRetries(tun)

	first.Close()
	cdn := f.mustNextControl(MsgTypeCDN)
	for range tun.keepRetries {
		again := f.mustNextControl(MsgTypeCDN)
		assert.Equal(t, cdn.raw, again.raw)
	}
	f.mustNextControl(MsgTypeStopCCN)

	assert.Eventually(t, func() bool { return !tun.Alive() }, waitFor, 5*time.Millisecond)
	requireSessionGone(t, tun, second, 0)
}

// The last session of a tunnel takes the tunnel with it, and the CDN is not
// sent again into a tunnel that is closed.
func TestTheCDNOfTheLastSessionIsNotRetransmittedAfterTheTunnelCloses(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	s := establishSession(t, tun, f)
	tun.ctrlBase = 250 * time.Millisecond
	tun.ctrlCap = 250 * time.Millisecond

	s.Close()
	cdn := f.mustNextControl(MsgTypeCDN)
	stop := f.mustNextControl(MsgTypeStopCCN)
	assert.Equal(t, cdn.hdr.Ns+1, stop.hdr.Ns, "the CDN left before the StopCCN")
	assert.False(t, tun.Alive())
	_, more := f.nextPacket(4 * tun.ctrlBase)
	assert.False(t, more, "a closed tunnel sends no retransmission")
}

// An ICRQ that the LNS does not acknowledge, while it acknowledges a message
// that was sent before it, proves that the control connection works. The call
// fails with a time-out and the tunnel and its other sessions stay.
//
// The ICRQ keeps its Ns, and the LNS takes no later message before it, so the
// tunnel goes on sending it after the call gave up. The call sends the ICRQ two
// times on its schedule; the third transmission is the first one after the
// time-out. When the LNS acknowledges the ICRQ it has a call that the LAC gave
// up, and the LAC clears it with a CDN that names the call by the Assigned
// Session ID of the ICRQ, with the Session ID 0 in the header.
func TestAnUnacknowledgedICRQKeepsTheTunnelWhenThePeerAcknowledgedOtherMessages(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	bystander := establishSession(t, tun, f)
	slowSchedule(tun)
	tun.keepRetries = patientKeepRetries

	_, earlierNs, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()
	icrq := f.mustNextControl(MsgTypeICRQ)
	require.Equal(t, earlierNs+1, icrq.hdr.Ns)
	f.sendZLB(earlierNs + 1)

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "recv ICRP")
		assert.ErrorIs(t, err, errControlTimeout)
		assert.NotErrorIs(t, err, errTunnelClosed)
	case <-time.After(slowScheduleWait):
		t.Fatal("CreateSession did not give up on the unacknowledged ICRQ")
	}
	assert.True(t, tun.Alive())
	assert.False(t, sessionIsClosed(bystander))
	assert.Equal(t, 1, tun.SessionCount())

	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	for transmission := 2; transmission <= 3; transmission++ {
		again, _ := awaitControl(t, f, MsgTypeICRQ)
		assert.Equal(t, icrq.raw, again.raw, "transmission %d of the ICRQ is byte-identical", transmission)
	}
	f.sendZLB(icrq.hdr.Ns + 1)

	cdn, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, icrq.hdr.Ns+1, cdn.hdr.Ns, "the CDN takes the Ns after the ICRQ")
	assert.Equal(t, uint16(0), cdn.hdr.Session, "the LAC read no session ID of the LNS for this call")
	cleared, err := AVPUint16(FindAVP(cdn.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	assert.Equal(t, localSID, cleared, "the CDN names the call of the ICRQ")
	_, _, text := parseResultCode(cdn.avps)
	assert.Equal(t, callGivenUpText, text)
	f.sendZLB(cdn.hdr.Ns + 1)

	assert.True(t, tun.Alive())
	assert.False(t, sessionIsClosed(bystander))
}

// The same rule for the ICCN. The LNS answered the ICRQ, so it holds the call
// whether or not the ICCN arrives: the CDN for it leaves when the call gives
// up, after the ICCN in Ns order and addressed to the session ID that the LNS
// assigned, and the ICCN is sent again after it.
func TestAnUnacknowledgedICCNKeepsTheTunnelWhenThePeerAcknowledgedOtherMessages(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	bystander := establishSession(t, tun, f)
	slowSchedule(tun)
	tun.keepRetries = patientKeepRetries

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()
	icrq := f.mustNextControl(MsgTypeICRQ)
	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)

	_, earlierNs, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	require.Equal(t, icrq.hdr.Ns+1, earlierNs)
	f.send(icrq.hdr.Ns+1, localSID, buildICRP(0x4343))
	iccn := f.mustNextControl(MsgTypeICCN)
	require.Equal(t, earlierNs+1, iccn.hdr.Ns)
	f.sendZLB(earlierNs + 1)

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "ICCN ack")
		assert.ErrorIs(t, err, errControlTimeout)
		assert.NotErrorIs(t, err, errTunnelClosed)
	case <-time.After(slowScheduleWait):
		t.Fatal("CreateSession did not give up on the unacknowledged ICCN")
	}
	assert.True(t, tun.Alive())
	assert.False(t, sessionIsClosed(bystander))
	assert.Equal(t, 1, tun.SessionCount())

	cdn, before := awaitControl(t, f, MsgTypeCDN)
	require.Len(t, before, 1, "the call sent the ICCN two times before it gave up")
	assert.Equal(t, iccn.raw, before[0].raw)
	assert.Equal(t, iccn.hdr.Ns+1, cdn.hdr.Ns, "the CDN takes the Ns after the ICCN")
	assert.Equal(t, uint16(0x4343), cdn.hdr.Session, "the CDN is addressed to the session ID of the LNS")
	cleared, err := AVPUint16(FindAVP(cdn.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	assert.Equal(t, localSID, cleared)

	again, _ := awaitControl(t, f, MsgTypeICCN)
	assert.Equal(t, iccn.raw, again.raw, "the ICCN is sent again after the call gave up")
	f.sendZLB(iccn.hdr.Ns + 1)
	cdnAgain, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, cdn.raw, cdnAgain.raw, "the CDN is sent again until the LNS acknowledges it")
	f.sendZLB(cdn.hdr.Ns + 1)

	assert.True(t, tun.Alive())
	assert.False(t, sessionIsClosed(bystander))
}

// An ICRQ that the LNS does not acknowledge while a message that was sent
// before it is still in retransmission proves nothing about the control
// connection: the LNS takes messages in sequence and cannot acknowledge the
// ICRQ before the earlier message, and that message is on a longer schedule
// than the call. The call fails with a time-out, and the tunnel and its other
// sessions stay. Whether the tunnel is cleared is for the earlier message to
// decide at the end of its own schedule.
//
// Here the earlier message is a HELLO that the LNS acknowledges after the call
// gave up. The ICRQ is then still in retransmission, and the LNS answers it
// with an ICRP. The call is gone, so the LAC clears it at the LNS with a CDN,
// and that CDN is addressed to the session ID of the ICRP: the control channel
// of the call went with the ICRQ.
//
// The call has a schedule of two seconds in all and the HELLO one of half a
// minute, so the test has seconds for each of its steps.
func TestAnUnacknowledgedICRQBehindAnEarlierMessageDoesNotClearTheTunnel(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	bystander := establishSession(t, tun, f)
	slowSchedule(tun)
	tun.keepRetries = patientKeepRetries

	hello, helloNs, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	helloDone := make(chan error, 1)
	go func() { helloDone <- tun.retransmitUntilAcked("HELLO", hello, helloNs) }()
	f.mustNextControl(MsgTypeHello)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()
	icrq, _ := awaitControl(t, f, MsgTypeICRQ)
	require.Equal(t, helloNs+1, icrq.hdr.Ns)
	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "recv ICRP")
		assert.ErrorIs(t, err, errControlTimeout)
		assert.NotErrorIs(t, err, errTunnelClosed,
			"an ICRQ behind an unacknowledged message is no evidence of a lost control connection")
	case <-time.After(slowScheduleWait):
		t.Fatal("CreateSession did not give up on the unacknowledged ICRQ")
	}
	assert.True(t, tun.Alive(), "the earlier message decides on its own schedule")
	assert.False(t, sessionIsClosed(bystander))
	assert.Equal(t, 1, tun.SessionCount())

	f.sendZLB(helloNs + 1)
	select {
	case err := <-helloDone:
		require.NoError(t, err)
	case <-time.After(slowScheduleWait):
		t.Fatal("the acknowledgement did not end the retransmission of the HELLO")
	}

	const lnsSID uint16 = 0x4343
	f.send(icrq.hdr.Ns+1, localSID, buildICRP(lnsSID))
	cdn, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, icrq.hdr.Ns+1, cdn.hdr.Ns, "the CDN takes the Ns after the ICRQ")
	assert.Equal(t, lnsSID, cdn.hdr.Session, "the CDN is addressed to the session ID of the ICRP")
	cleared, err := AVPUint16(FindAVP(cdn.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	assert.Equal(t, localSID, cleared)
	f.sendZLB(cdn.hdr.Ns + 1)

	assert.True(t, tun.Alive())
	assert.False(t, sessionIsClosed(bystander))
}

// The same rule for the ICCN. A HELLO takes the Ns between the ICRQ and the
// ICCN of a call and is not acknowledged; the ICRP acknowledges the ICRQ only.
// The ICCN is then behind the HELLO, and its call gives up with a time-out and
// leaves the tunnel. The LNS acknowledges the HELLO, the ICCN and the CDN of
// the call afterwards.
func TestAnUnacknowledgedICCNBehindAnEarlierMessageDoesNotClearTheTunnel(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	bystander := establishSession(t, tun, f)
	slowSchedule(tun)
	tun.keepRetries = patientKeepRetries

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()
	icrq := f.mustNextControl(MsgTypeICRQ)
	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)

	hello, helloNs, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	require.Equal(t, icrq.hdr.Ns+1, helloNs)
	helloDone := make(chan error, 1)
	go func() { helloDone <- tun.retransmitUntilAcked("HELLO", hello, helloNs) }()

	const lnsSID uint16 = 0x4343
	f.send(icrq.hdr.Ns+1, localSID, buildICRP(lnsSID))
	iccn, _ := awaitControl(t, f, MsgTypeICCN)
	require.Equal(t, helloNs+1, iccn.hdr.Ns)

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "ICCN ack")
		assert.ErrorIs(t, err, errControlTimeout)
		assert.NotErrorIs(t, err, errTunnelClosed,
			"an ICCN behind an unacknowledged message is no evidence of a lost control connection")
	case <-time.After(slowScheduleWait):
		t.Fatal("CreateSession did not give up on the unacknowledged ICCN")
	}
	assert.True(t, tun.Alive(), "the earlier message decides on its own schedule")
	assert.False(t, sessionIsClosed(bystander))
	assert.Equal(t, 1, tun.SessionCount())

	cdn, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, iccn.hdr.Ns+1, cdn.hdr.Ns, "the CDN takes the Ns after the ICCN")
	assert.Equal(t, lnsSID, cdn.hdr.Session)

	f.sendZLB(helloNs + 1)
	select {
	case err := <-helloDone:
		require.NoError(t, err)
	case <-time.After(slowScheduleWait):
		t.Fatal("the acknowledgement did not end the retransmission of the HELLO")
	}
	f.sendZLB(cdn.hdr.Ns + 1)
	assert.True(t, tun.Alive())
	assert.False(t, sessionIsClosed(bystander))
}

// The delivery of an ICRQ that its call gave up, from its start to its end: the
// ICRQ is sent again until the LNS acknowledges it, then the CDN is sent and
// sent again until the LNS acknowledges it, and then the goroutine ends. The
// LNS acknowledges the ICRQ and does not answer it, so the LAC has no session
// ID of the LNS and the CDN has the Session ID 0 in its header.
func TestTheICRQOfACallThatGaveUpIsDeliveredAndItsCallIsCleared(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	tun.ctrlBase = 200 * time.Millisecond
	tun.ctrlCap = 200 * time.Millisecond
	tun.keepRetries = 5 * patientKeepRetries

	const localSID uint16 = 0x0707
	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildICRQ(localSID, 1, "5551234"))
	require.NoError(t, err)
	done := make(chan struct{})
	answers := tun.registerPendingCtrl(localSID)
	go func() { defer close(done); tun.withdrawICRQ(pkt, ns, localSID, answers) }()

	icrq := f.mustNextControl(MsgTypeICRQ)
	again := f.mustNextControl(MsgTypeICRQ)
	assert.Equal(t, icrq.raw, again.raw)
	f.sendZLB(ns + 1)

	cdn, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, ns+1, cdn.hdr.Ns)
	assert.Equal(t, uint16(0), cdn.hdr.Session)
	cleared, err := AVPUint16(FindAVP(cdn.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	assert.Equal(t, localSID, cleared)
	cdnAgain, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, cdn.raw, cdnAgain.raw, "the CDN is sent again until the LNS acknowledges it")
	select {
	case <-done:
		t.Fatal("the delivery ended before the CDN was acknowledged")
	default:
	}

	f.sendZLB(cdn.hdr.Ns + 1)
	select {
	case <-done:
	case <-time.After(waitFor):
		t.Fatal("the delivery did not end when the CDN was acknowledged")
	}
	assert.True(t, tun.Alive())
}

// An LNS answers an ICRQ that it takes, also when the call of that ICRQ gave
// up in the meantime, and its ICRP carries both the acknowledgement and the
// session ID that it assigned. RFC 2661 s4.4.4 puts that ID in the header of
// every later message of the session, so the CDN that clears the call is
// addressed to it, and an LNS that finds a call by the header alone clears it.
// The control channel of the call is registered until the delivery ends, and
// not after it.
//
// The LAC waits one step of the schedule for the answer after the
// acknowledgement. The step is one second here, so the receive loop has that
// long to hand over the ICRP whose Nr it has just read.
func TestTheCDNOfACallThatGaveUpIsAddressedToTheSessionOfTheICRP(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	tun.ctrlBase = time.Second
	tun.ctrlCap = time.Second
	tun.keepRetries = patientKeepRetries

	const localSID, lnsSID uint16 = 0x0707, 0x4343
	answers := tun.registerPendingCtrl(localSID)
	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildICRQ(localSID, 1, "5551234"))
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { defer close(done); tun.withdrawICRQ(pkt, ns, localSID, answers) }()

	f.mustNextControl(MsgTypeICRQ)
	f.send(ns+1, localSID, buildICRP(lnsSID))

	cdn, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, ns+1, cdn.hdr.Ns)
	assert.Equal(t, lnsSID, cdn.hdr.Session, "the CDN is addressed to the session ID of the ICRP")
	cleared, err := AVPUint16(FindAVP(cdn.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	assert.Equal(t, localSID, cleared)
	_, _, text := parseResultCode(cdn.avps)
	assert.Equal(t, callGivenUpText, text)

	f.sendZLB(cdn.hdr.Ns + 1)
	select {
	case <-done:
	case <-time.After(slowScheduleWait):
		t.Fatal("the delivery did not end when the CDN was acknowledged")
	}
	assert.False(t, controlChannelRegistered(tun, localSID), "the control channel of the call is given back")
	assert.True(t, tun.Alive())
}

// An LNS that answers the ICRQ of such a call with a CDN has refused or cleared
// the call itself. It holds nothing, so the LAC sends no CDN and the delivery
// ends with the acknowledgement of the ICRQ.
func TestACallThatGaveUpAndThatTheLNSRefusesGetsNoCDN(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	tun.ctrlBase = time.Second
	tun.ctrlCap = time.Second
	tun.keepRetries = patientKeepRetries

	const localSID, lnsSID uint16 = 0x0707, 0x4343
	answers := tun.registerPendingCtrl(localSID)
	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildICRQ(localSID, 1, "5551234"))
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { defer close(done); tun.withdrawICRQ(pkt, ns, localSID, answers) }()

	f.mustNextControl(MsgTypeICRQ)
	f.send(ns+1, localSID, BuildCDN(lnsSID, 2, 4, "no resources for this call"))

	select {
	case <-done:
	case <-time.After(slowScheduleWait):
		t.Fatal("the delivery did not end when the LNS refused the call")
	}
	assert.Zero(t, countOfType(t, controlPackets(f), MsgTypeCDN), "the LNS holds no call to clear")
	assert.False(t, controlChannelRegistered(tun, localSID))
	assert.True(t, tun.Alive())
}

// controlChannelRegistered reports whether a control channel is registered for
// a local session ID.
func controlChannelRegistered(tun *Tunnel, sid uint16) bool {
	tun.pendingCtrlMu.Lock()
	defer tun.pendingCtrlMu.Unlock()
	_, ok := tun.pendingCtrls[sid]
	return ok
}

// The channel of a call that gave up can stay registered for a long time. When
// its session ID has come round to a new call in that time, the end of the old
// registration leaves the channel of the new call in place.
func TestAControlChannelIsGivenBackOnlyByItsOwnRegistration(t *testing.T) {
	tun := newTunnel(&timeoutConn{}, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	const sid uint16 = 0x0707

	old := tun.registerPendingCtrl(sid)
	current := tun.registerPendingCtrl(sid)
	tun.unregisterPendingCtrl(sid, old)
	tun.pendingCtrlMu.Lock()
	registered := tun.pendingCtrls[sid]
	tun.pendingCtrlMu.Unlock()
	assert.True(t, registered == current, "the registration of the new call stays")

	tun.unregisterPendingCtrl(sid, current)
	assert.False(t, controlChannelRegistered(tun, sid))
}

// The CDN of a call that gave up must not be lost to a socket that refuses one
// write: the LNS holds the call, and for an ICCN the acknowledged ICCN even
// completes it. A CDN that the socket refused took no Ns; it is written again
// at the intervals of the schedule until the socket takes it, with the Ns
// after the message of the call, and is then delivered like every CDN.
//
// The wire refuses the first CDN that the LAC writes and takes every other
// packet, so the point of the refusal does not depend on timing.
func TestTheCDNOfACallThatGaveUpIsWrittenAgainWhenTheSocketRefusedIt(t *testing.T) {
	const localSID, lnsSID uint16 = 0x0707, 0x4343
	for _, tc := range []struct {
		name     string
		msgType  uint16
		session  uint16
		payload  []byte
		withdraw func(tun *Tunnel, pkt []byte, ns uint16)
	}{
		{
			"after an ICRQ", MsgTypeICRQ, 0, BuildICRQ(localSID, 1, "5551234"),
			func(tun *Tunnel, pkt []byte, ns uint16) {
				tun.withdrawICRQ(pkt, ns, localSID, tun.registerPendingCtrl(localSID))
			},
		},
		{
			"after an ICCN", MsgTypeICCN, lnsSID, BuildICCN(),
			func(tun *Tunnel, pkt []byte, ns uint16) { tun.withdrawICCN(pkt, ns, localSID, lnsSID) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tun, f, wire := establishTunnelOverFailingWire(t)
			tun.ctrlBase = 200 * time.Millisecond
			tun.ctrlCap = 200 * time.Millisecond
			tun.keepRetries = 5 * patientKeepRetries
			wire.refuseNext(MsgTypeCDN, 1)

			pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, tc.session, tc.payload)
			require.NoError(t, err)
			done := make(chan struct{})
			go func() { defer close(done); tc.withdraw(tun, pkt, ns) }()

			f.mustNextControl(tc.msgType)
			f.sendZLB(ns + 1)

			cdn, _ := awaitControl(t, f, MsgTypeCDN)
			assert.Equal(t, 1, wire.refusals(), "the socket refused the first write of the CDN")
			assert.Equal(t, ns+1, cdn.hdr.Ns, "the refused CDN took no Ns")
			assert.Equal(t, tc.session, cdn.hdr.Session)
			cleared, err := AVPUint16(FindAVP(cdn.avps, 0, AVPAssignedSessionID))
			require.NoError(t, err)
			assert.Equal(t, localSID, cleared)

			f.sendZLB(cdn.hdr.Ns + 1)
			select {
			case <-done:
			case <-time.After(waitFor):
				t.Fatal("the delivery did not end when the CDN was acknowledged")
			}
			assert.True(t, tun.Alive())
		})
	}
}

// The same for an ICCN: the CDN leaves at once, the ICCN and then the CDN are
// sent again until each is acknowledged, and then the goroutine ends.
func TestTheICCNOfACallThatGaveUpIsDeliveredAndItsCallIsCleared(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	tun.ctrlBase = 200 * time.Millisecond
	tun.ctrlCap = 200 * time.Millisecond
	tun.keepRetries = 5 * patientKeepRetries

	const localSID, remoteSID uint16 = 0x0707, 0x4343
	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, remoteSID, BuildICCN())
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { defer close(done); tun.withdrawICCN(pkt, ns, localSID, remoteSID) }()

	iccn := f.mustNextControl(MsgTypeICCN)
	cdn := f.mustNextControl(MsgTypeCDN)
	assert.Equal(t, ns+1, cdn.hdr.Ns, "the CDN leaves before the first retransmission of the ICCN")
	assert.Equal(t, remoteSID, cdn.hdr.Session)
	cleared, err := AVPUint16(FindAVP(cdn.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	assert.Equal(t, localSID, cleared)

	again := f.mustNextControl(MsgTypeICCN)
	assert.Equal(t, iccn.raw, again.raw)
	f.sendZLB(ns + 1)
	cdnAgain, _ := awaitControl(t, f, MsgTypeCDN)
	assert.Equal(t, cdn.raw, cdnAgain.raw)
	select {
	case <-done:
		t.Fatal("the delivery ended before the CDN was acknowledged")
	default:
	}

	f.sendZLB(cdn.hdr.Ns + 1)
	select {
	case <-done:
	case <-time.After(waitFor):
		t.Fatal("the delivery did not end when the CDN was acknowledged")
	}
	assert.True(t, tun.Alive())
}

// A tunnel that closes ends the delivery of each message that a call gave up,
// at once and whatever is left of the schedule, so no goroutine of a call
// outlives its tunnel.
func TestTheMessagesOfACallThatGaveUpEndWithTheTunnel(t *testing.T) {
	const localSID, remoteSID uint16 = 0x0707, 0x4343
	for _, tc := range []struct {
		name     string
		msgType  uint16
		session  uint16
		payload  []byte
		withdraw func(tun *Tunnel, pkt []byte, ns uint16)
	}{
		{
			"an ICRQ", MsgTypeICRQ, 0, BuildICRQ(localSID, 1, "5551234"),
			func(tun *Tunnel, pkt []byte, ns uint16) {
				tun.withdrawICRQ(pkt, ns, localSID, tun.registerPendingCtrl(localSID))
			},
		},
		{
			"an ICCN", MsgTypeICCN, remoteSID, BuildICCN(),
			func(tun *Tunnel, pkt []byte, ns uint16) { tun.withdrawICCN(pkt, ns, localSID, remoteSID) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tun, f := establishTunnel(t, 0)
			pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, tc.session, tc.payload)
			require.NoError(t, err)
			done := make(chan struct{})
			go func() { defer close(done); tc.withdraw(tun, pkt, ns) }()
			f.mustNextControl(tc.msgType)
			select {
			case <-done:
				t.Fatal("the delivery ended with the message unacknowledged and the tunnel up")
			case <-time.After(waitNot):
			}

			tun.Close()
			select {
			case <-done:
			case <-time.After(waitFor):
				t.Fatal("the delivery outlived its tunnel")
			}
		})
	}
}

// The short count of an LNS that has a fallback is for the messages that a
// subscriber waits for. A HELLO goes through the full count before it costs the
// tunnel, whatever the count of the calls is: no subscriber waits for it, and
// the tunnel that it clears carries sessions.
func TestAHelloKeepsTheFullCountOnATunnelWithTheShortBudget(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	s := establishSession(t, tun, f)
	tun.ctrlBase = 5 * time.Millisecond
	tun.ctrlCap = 20 * time.Millisecond
	tun.ctrlRetries = fastSetupRetries

	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- tun.retransmitUntilAcked("HELLO", pkt, ns) }()

	first := f.mustNextControl(MsgTypeHello)
	for retransmission := 1; retransmission <= maxCtrlRetries; retransmission++ {
		again := f.mustNextControl(MsgTypeHello)
		assert.Equal(t, first.raw, again.raw, "retransmission %d", retransmission)
	}
	f.mustNextControl(MsgTypeStopCCN)

	select {
	case err := <-done:
		assert.ErrorIs(t, err, errTunnelClosed)
		assert.ErrorContains(t, err, "after 5 retransmissions")
	case <-time.After(waitFor):
		t.Fatal("the retransmission of the HELLO did not end")
	}
	requireSessionGone(t, tun, s, 0)
}

// The same for the CDN of a session that closes.
func TestACDNKeepsTheFullCountOnATunnelWithTheShortBudget(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	first := establishSessionAs(t, tun, f, 0x4242)
	second := establishSessionAs(t, tun, f, 0x4343)
	tun.ctrlBase = 5 * time.Millisecond
	tun.ctrlCap = 20 * time.Millisecond
	tun.ctrlRetries = fastSetupRetries

	first.Close()
	cdn := f.mustNextControl(MsgTypeCDN)
	for retransmission := 1; retransmission <= maxCtrlRetries; retransmission++ {
		again := f.mustNextControl(MsgTypeCDN)
		assert.Equal(t, cdn.raw, again.raw, "retransmission %d", retransmission)
	}
	f.mustNextControl(MsgTypeStopCCN)
	requireSessionGone(t, tun, second, 0)
}

// An acknowledgement counts on whatever control message carries it. The LNS may
// put it on a message that it sends again, which the LAC has had already, or on
// one that is ahead of the expected Ns: the body of such a message is left out,
// and its Nr is read.
func TestTheNrOfAMessageOutOfSequenceAcknowledges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nsOff uint16
	}{
		{"a duplicate of the last message", 0xFFFF},
		{"a message ahead of the expected one", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tun, f := establishTunnel(t, 0)
			_, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
			require.NoError(t, err)
			f.mustNextControl(MsgTypeHello)
			expected := tun.nr.Load()

			f.sendAt(uint16(expected)+tc.nsOff, ns+1, 0, BuildHello())
			require.NoError(t, tun.waitForPeerAck(ns, waitFor),
				"the Nr of a message whose Ns is not the expected one is an acknowledgement")
			zlb := f.mustNextPacket()
			assert.True(t, zlb.zlb, "the message is acknowledged with a ZLB")
			assert.Equal(t, expected, tun.nr.Load(), "and its body is not taken")
		})
	}
}

// An Nr that is past the next Ns of the LAC acknowledges a message that was
// never sent. It is ignored: if it were stored, every later message would count
// as acknowledged with no delivery, and no schedule would ever end.
func TestAnNrPastTheNextNsAcknowledgesNothing(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	before := tun.currentPeerNr()
	next := uint16(tun.ns.Load())

	f.sendZLB(next + 1)
	f.sendZLB(next + 0x4000)
	f.barrier(tun)
	assert.Equal(t, before, tun.currentPeerNr(), "no Nr past the next Ns is stored")

	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	require.Equal(t, next, ns)
	assert.False(t, tun.peerAcked(ns))
	done := make(chan error, 1)
	go func() { done <- tun.retransmitUntilAcked("HELLO", pkt, ns) }()
	f.mustNextControl(MsgTypeHello)
	select {
	case <-done:
		t.Fatal("the HELLO counted as acknowledged before the LNS acknowledged it")
	case <-time.After(waitNot):
	}

	f.sendZLB(ns + 1)
	select {
	case err := <-done:
		require.NoError(t, err, "the true acknowledgement is taken")
	case <-time.After(waitFor):
		t.Fatal("the acknowledgement did not end the retransmission")
	}
}

// Several calls reach the end of their schedules together on a control
// connection that is lost. The tunnel is cleared one time: one line in the log
// and one StopCCN on the wire, and every call fails.
func TestCallsThatGiveUpTogetherClearTheTunnelOneTime(t *testing.T) {
	tun, f, logs := establishObservedTunnel(t)
	fastRetries(tun)

	const calls = 8
	errs := make(chan error, calls)
	start := make(chan struct{})
	for range calls {
		go func() {
			<-start
			_, err := tun.CreateSession(testSubscriber, "5551234")
			errs <- err
		}()
	}
	close(start)

	cleared := 0
	for range calls {
		select {
		case err := <-errs:
			require.Error(t, err)
			if errors.Is(err, errTunnelClosed) {
				cleared++
			}
		case <-time.After(waitFor):
			t.Fatal("a call did not give up")
		}
	}
	assert.Positive(t, cleared, "the call that cleared the tunnel says that the tunnel is gone")
	assert.False(t, tun.Alive())
	assert.Equal(t, 1, logs.FilterMessageSnippet(clearedText).Len(),
		"the clear is reported by the one call that closed the tunnel")
	assert.Equal(t, 1, countOfType(t, controlPackets(f), MsgTypeStopCCN))
}

// A caller reports the loss of a new tunnel after another tunnel to the same
// LNS came up. The LNS is reachable, so the report sets no mark.
func TestALateReportOfALostTunnelSetsNoMarkWhileANewerTunnelIsAlive(t *testing.T) {
	lns := newUDPLNS(t)
	m, logs := newObservedManager(t)
	patientSchedule(m)
	key := tunnelCacheKey(lns.addr, "")

	s, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.NoError(t, err)
	t.Cleanup(s.Close)

	wire := newDeadWire()
	t.Cleanup(func() { _ = wire.Close() })
	lost := newTunnel(wire, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	m.markUnreachable(key, lns.addr, lost, errors.New("the tunnel was lost"))

	m.mu.Lock()
	_, marked := m.heldDown[key]
	m.mu.Unlock()
	assert.False(t, marked)
	assert.Zero(t, logs.FilterMessage(markedUnreachable).Len())

	next, err := m.CreateSessionOn(configOf(lns), "bob", "bob")
	require.NoError(t, err, "the LNS is not held down")
	t.Cleanup(next.Close)
	assert.Same(t, s.tunnel, next.tunnel)
}

// The same report while a set-up to the LNS is in progress sets no mark either:
// the result of that set-up is newer evidence, and it decides.
func TestALateReportOfALostTunnelLeavesTheDecisionToTheSetUpInProgress(t *testing.T) {
	lns := newUDPLNS(t)
	m, logs := newObservedManager(t)
	patientSchedule(m)
	key := tunnelCacheKey(lns.addr, "")
	arrived, release := lns.holdSCCRQ()
	t.Cleanup(release)

	type result struct {
		s   *Session
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := m.CreateSession(lns.addr, "", "bob", "bob")
		done <- result{s, err}
	}()
	select {
	case <-arrived:
	case <-time.After(waitFor):
		t.Fatal("the SCCRQ did not arrive")
	}

	wire := newDeadWire()
	t.Cleanup(func() { _ = wire.Close() })
	lost := newTunnel(wire, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	m.markUnreachable(key, lns.addr, lost, errors.New("the tunnel was lost"))

	m.mu.Lock()
	_, marked := m.heldDown[key]
	d := m.dials[key]
	decides := d != nil && d.holdDown
	m.mu.Unlock()
	assert.False(t, marked, "nothing is marked while the set-up runs")
	assert.True(t, decides, "a failure of the set-up in progress marks the LNS")

	release()
	select {
	case r := <-done:
		require.NoError(t, r.err)
		t.Cleanup(r.s.Close)
	case <-time.After(slowScheduleWait):
		t.Fatal("the set-up did not end")
	}
	assert.Zero(t, logs.FilterMessage(markedUnreachable).Len())
	next, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	require.NoError(t, err, "the tunnel came up, so the LNS is not held down")
	t.Cleanup(next.Close)
}

// With no tunnel and no set-up to contradict it, the report sets the mark.
func TestAReportOfALostTunnelMarksAnLNSWithNoTunnelAndNoSetUp(t *testing.T) {
	lns := newUDPLNS(t)
	m, logs := newObservedManager(t)
	m.HoldDown = time.Minute
	key := tunnelCacheKey(lns.addr, "")

	wire := newDeadWire()
	t.Cleanup(func() { _ = wire.Close() })
	lost := newTunnel(wire, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	m.markUnreachable(key, lns.addr, lost, errors.New("the tunnel was lost"))

	assert.Equal(t, 1, logs.FilterMessage(markedUnreachable).Len())
	_, err := m.CreateSessionOn(configOf(lns), "alice", "alice")
	assert.True(t, isHeldDown(err))
	sccrqs, _, _ := lns.counts()
	assert.Zero(t, sccrqs, "nothing is sent to an LNS that is held down")
}
