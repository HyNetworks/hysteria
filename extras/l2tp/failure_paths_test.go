package l2tp

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// What happens when the wire, or the LNS, misbehaves.
//
// The happy paths are covered elsewhere. These are the ones a LAC in production
// actually meets: an LNS that answers the handshake and then goes quiet, a
// socket that stops accepting writes mid-session, a peer that sends something
// that does not decode. None of them may hang, and none may take a tunnel down
// that other subscribers are still using.
//
// The control retransmission schedule is per-tunnel (ctrlBase/ctrlCap/
// ctrlRetries) so these run in milliseconds instead of the tens of seconds the
// production 1s-doubling schedule would cost.

// fastRetryCount is the retransmission count that fastRetries sets.
const fastRetryCount = 2

// fastRetries shortens a tunnel's control retransmission schedule, with the
// same count for the messages of a call and for the messages that
// retransmitUntilAcked delivers. Call it while no handshake of the tunnel is in
// progress. A handshake that must succeed runs before it, on the schedule of
// the constants, so that a reply which is some milliseconds late cannot cause a
// retransmission.
func fastRetries(t *Tunnel) {
	t.ctrlBase = 5 * time.Millisecond
	t.ctrlCap = 20 * time.Millisecond
	t.ctrlRetries = fastRetryCount
	t.keepRetries = fastRetryCount
}

// fastAfterConn is the LAC side of a wire that shortens the schedule of its
// tunnel at one exact point of a handshake: when the tunnel has read the first
// control message of one type from the LNS. The steps before that point run on
// the schedule of the constants, and only the step after it, which the test
// wants to time out, runs in milliseconds.
//
// fastRetries runs on the goroutine that reads, before the message is acted on.
// The message type must be one that the goroutine of the handshake reads
// itself, as Establish reads the SCCRP: only then does the handshake read the
// schedule after it was written. A message that the receive loop reads for a
// call is not such a message, because the call reads the schedule on its own
// goroutine.
type fastAfterConn struct {
	net.Conn
	tun     *Tunnel
	msgType uint16
	once    sync.Once
}

func (c *fastAfterConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		return n, err
	}
	hdr, off, derr := DecodeHeader(b[:n])
	if derr != nil || !hdr.IsControl || off >= n {
		return n, nil
	}
	avps, aerr := DecodeAVPs(b[off:n])
	if aerr != nil {
		return n, nil
	}
	if got, terr := GetMessageType(avps); terr == nil && got == c.msgType {
		c.once.Do(func() { fastRetries(c.tun) })
	}
	return n, nil
}

// tunnelFastAfter returns a tunnel that is not yet established, on a wire to a
// fake LNS, whose schedule becomes the one of fastRetries when it has read the
// first message of msgType.
func tunnelFastAfter(t *testing.T, msgType uint16) (*Tunnel, *fakeLNS) {
	t.Helper()
	f, lacConn := newFakeLNS(t)
	wire := &fastAfterConn{Conn: lacConn, msgType: msgType}
	tun := newTunnel(wire, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	tun.nextSID = 1
	wire.tun = tun
	t.Cleanup(tun.Close)
	return tun, f
}

// slowSchedule gives the calls of a tunnel a schedule of two seconds in all:
// one retransmission after one second and the end one second later. It is for
// a test in which an acknowledgement from the fake LNS must arrive before the
// schedule ends, so that the margin is seconds. The count of
// retransmitUntilAcked stays the one of the constants. Call it while no
// handshake of the tunnel is in progress.
func slowSchedule(t *Tunnel) {
	t.ctrlBase = time.Second
	t.ctrlCap = time.Second
	t.ctrlRetries = 1
}

// slowScheduleWait is how long a test waits for the end of a slowSchedule.
const slowScheduleWait = 10 * time.Second

// writeFailConn allows a fixed number of writes through to the wrapped
// connection and fails every one after that, which is how a socket that goes
// away part-way through a handshake behaves. A negative allowance means "no
// limit", so a test can let the tunnel come up and then take the wire away.
// It counts the writes that it let through and those that it refused.
//
// refuseNext makes it refuse, whatever the allowance is, the next control
// messages of one type. That is a socket that refuses one write and takes the
// next one, at a point of the exchange that the message type fixes and no
// timing does.
type writeFailConn struct {
	net.Conn
	mu         sync.Mutex
	allow      int
	sent       int
	refused    int
	refuseType uint16
	refuseLeft int
}

var errWireGone = errors.New("wire is gone")

const unlimitedWrites = -1

func (c *writeFailConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.refuseLeft > 0 && isControlOfType(b, c.refuseType) {
		c.refuseLeft--
		c.refused++
		c.mu.Unlock()
		return 0, errWireGone
	}
	if c.allow == 0 {
		c.refused++
		c.mu.Unlock()
		return 0, errWireGone
	}
	if c.allow > 0 {
		c.allow--
	}
	c.sent++
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// isControlOfType reports whether a packet is a control message of one type.
func isControlOfType(pkt []byte, want uint16) bool {
	hdr, off, err := DecodeHeader(pkt)
	if err != nil || !hdr.IsControl || off >= len(pkt) {
		return false
	}
	avps, err := DecodeAVPs(pkt[off:])
	if err != nil {
		return false
	}
	got, err := GetMessageType(avps)
	return err == nil && got == want
}

// refuseNext makes the next n writes of a control message of msgType fail.
func (c *writeFailConn) refuseNext(msgType uint16, n int) {
	c.mu.Lock()
	c.refuseType, c.refuseLeft = msgType, n
	c.mu.Unlock()
}

// stopWrites makes every subsequent write fail.
func (c *writeFailConn) stopWrites() { c.setAllowance(0) }

func (c *writeFailConn) setAllowance(n int) {
	c.mu.Lock()
	c.allow = n
	c.mu.Unlock()
}

func (c *writeFailConn) writes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent
}

func (c *writeFailConn) refusals() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused
}

// deadWireConn accepts nothing and delivers nothing: writes fail immediately
// and reads block until it is closed.
type deadWireConn struct{ closed chan struct{} }

func newDeadWire() *deadWireConn { return &deadWireConn{closed: make(chan struct{})} }

func (c *deadWireConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}
func (c *deadWireConn) Write([]byte) (int, error) { return 0, errWireGone }

func (c *deadWireConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}
func (c *deadWireConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (c *deadWireConn) RemoteAddr() net.Addr             { return dummyAddr{} }
func (c *deadWireConn) SetDeadline(time.Time) error      { return nil }
func (c *deadWireConn) SetReadDeadline(time.Time) error  { return nil }
func (c *deadWireConn) SetWriteDeadline(time.Time) error { return nil }

// ---------------------------------------------------------------------------
// Tunnel handshake against a wire that fails
// ---------------------------------------------------------------------------

func TestEstablishReportsASocketThatCannotSendTheSCCRQ(t *testing.T) {
	_, lacConn := newFakeLNS(t)
	tun := newTunnel(&writeFailConn{Conn: lacConn, allow: 0}, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	fastRetries(tun)

	err := tun.Establish()
	require.Error(t, err)
	assert.ErrorContains(t, err, "send SCCRQ")
	assert.ErrorIs(t, err, errWireGone)
}

// A read error that is not a timeout is not something a retransmission can fix,
// so it must end the handshake rather than burn the whole retry budget.
func TestEstablishGivesUpImmediatelyOnANonTimeoutReadError(t *testing.T) {
	f, lacConn := newFakeLNS(t)
	tun := newTunnel(lacConn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())

	errCh := make(chan error, 1)
	go func() { errCh <- tun.Establish() }()

	f.mustNextControl(MsgTypeSCCRQ)
	require.NoError(t, f.conn.Close()) // the LNS vanishes: EOF, not a timeout

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "recv SCCRP")
		assert.NotContains(t, err.Error(), "retries",
			"an EOF is final; retransmitting into a closed socket is pointless")
	case <-time.After(waitFor):
		t.Fatal("Establish did not return after the LNS went away")
	}
}

// The SCCCN is the last message of the handshake and the socket can fail on it
// like any other. The tunnel must be torn down rather than left half-open.
func TestEstablishTearsDownWhenTheSCCCNCannotBeSent(t *testing.T) {
	f, lacConn := newFakeLNS(t)
	// SCCRQ and the ZLB acknowledging the SCCRP get through; the SCCCN does not.
	wire := &writeFailConn{Conn: lacConn, allow: 2}
	tun := newTunnel(wire, lacTunnelID, "test-lac", nil, 0, zap.NewNop())

	errCh := make(chan error, 1)
	go func() { errCh <- tun.Establish() }()

	sccrq := f.mustNextControl(MsgTypeSCCRQ)
	f.send(sccrq.hdr.Ns+1, 0, buildSCCRP(lnsTunnelID))

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "send SCCCN")
	case <-time.After(waitFor):
		t.Fatal("Establish did not return after the SCCCN could not be sent")
	}
	assert.False(t, tun.Alive(), "a handshake that failed must not leave the tunnel alive")
	assert.Equal(t, 2, wire.writes(), "the StopCCN could not go out either, and that is not fatal")
}

// An LNS that answers the SCCRQ and then never acknowledges the SCCCN leaves the
// control connection unusable. The LAC retransmits, then gives up.
//
// The SCCRQ is on the schedule of the constants, so the SCCRP has a second to
// arrive. The schedule becomes short when the tunnel has read the SCCRP, for
// the SCCCN only.
func TestEstablishRetransmitsTheSCCCNAndThenGivesUp(t *testing.T) {
	tun, f := tunnelFastAfter(t, MsgTypeSCCRP)

	errCh := make(chan error, 1)
	go func() { errCh <- tun.Establish() }()

	sccrq := f.mustNextControl(MsgTypeSCCRQ)
	f.send(sccrq.hdr.Ns+1, 0, buildSCCRP(lnsTunnelID))

	// Every transmission of the SCCCN carries the same Ns (RFC 2661 s5.8).
	first := f.mustNextControl(MsgTypeSCCCN)
	for range fastRetryCount {
		again := f.mustNextControl(MsgTypeSCCCN)
		assert.Equal(t, first.raw, again.raw, "an SCCCN retransmission is byte-identical")
	}

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "SCCCN ack")
	case <-time.After(waitFor):
		t.Fatal("Establish did not give up on the unacknowledged SCCCN")
	}
	assert.False(t, tun.Alive())
}

// ---------------------------------------------------------------------------
// recvControlDirect: what the pre-recvLoop reader tolerates
// ---------------------------------------------------------------------------

// Everything up to the last message here has to be skipped without ending the
// read, because during the handshake there is no recvLoop yet to absorb it: if
// this reader gave up on the first stray datagram, a single misdirected packet
// on a shared LNS port would stop a tunnel coming up.
func TestRecvControlDirectSkipsWhatItCannotUse(t *testing.T) {
	f, lacConn := newFakeLNS(t)
	tun := newTunnel(lacConn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	t.Cleanup(tun.Close)

	type res struct {
		avps []AVP
		err  error
	}
	resCh := make(chan res, 1)
	go func() {
		avps, err := tun.recvControlDirect(waitFor)
		resCh <- res{avps, err}
	}()

	// Not an L2TP header at all.
	f.write([]byte{0x00, 0x01, 0x02})
	// A data message: this reader only wants control.
	f.write(append(EncodeDataHeader(lacTunnelID, 7), 0x00, 0x21, 0xAA))
	// A control message out of sequence: acknowledged, not acted on.
	f.sendAt(9, 0, 0, BuildHello())
	// A zero-length body at the expected Ns: a ZLB ack carries nothing to return.
	f.sendAt(0, 0, 0, nil)
	// Finally something with a body that does not decode as AVPs.
	f.sendAt(1, 0, 0, []byte{0x00, 0x06})

	select {
	case r := <-resCh:
		require.Error(t, r.err)
		assert.ErrorContains(t, r.err, "decode AVPs")
	case <-time.After(waitFor):
		t.Fatal("recvControlDirect neither skipped nor returned")
	}
	assert.Equal(t, uint32(2), tun.nr.Load(),
		"only the two in-sequence control messages advanced Nr")
}

// ---------------------------------------------------------------------------
// Waiting for control responses
// ---------------------------------------------------------------------------

func TestWaitForControlEndsOnTimeoutAndOnTunnelClose(t *testing.T) {
	_, lacConn := newFakeLNS(t)
	tun := newTunnel(lacConn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())

	ch := make(chan controlMsg, 1)
	_, _, err := tun.waitForControl(ch, 10*time.Millisecond)
	assert.ErrorIs(t, err, errControlTimeout)

	tun.Close()
	_, _, err = tun.waitForControl(ch, waitFor)
	assert.ErrorIs(t, err, errTunnelClosed, "a closed tunnel must not make a waiter sit out its timeout")
}

func TestAClosedTunnelRefusesToSendAnything(t *testing.T) {
	_, lacConn := newFakeLNS(t)
	tun := newTunnel(lacConn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	tun.Close()

	assert.ErrorIs(t, tun.sendControl(lnsTunnelID, 0, BuildHello()), errTunnelClosed)
	assert.ErrorIs(t, tun.writePacket(EncodeControlHeader(lnsTunnelID, 0, 0, 0, 0)), errTunnelClosed)
	assert.ErrorIs(t, tun.SendData(1, framePPP(0x0021, []byte{0x45})), errTunnelClosed)
	assert.ErrorIs(t, tun.waitForPeerAck(0, waitFor), errTunnelClosed,
		"a waiter must be released when the tunnel dies, not left until its deadline")
}

// ---------------------------------------------------------------------------
// Session IDs
// ---------------------------------------------------------------------------

// Session ID 0 addresses the tunnel itself, so a tunnel has 65535 usable IDs.
// A LAC that somehow held all of them must refuse the next call rather than
// hand out a duplicate, which would make the LNS's replies ambiguous.
func TestATunnelWithNoFreeSessionIDRefusesTheCall(t *testing.T) {
	_, lacConn := newFakeLNS(t)
	tun := newTunnel(lacConn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	t.Cleanup(tun.Close)

	// Placeholders rather than real sessions: 65535 of those would allocate a
	// 256-frame receive queue each for no benefit. They still need the fields
	// the tunnel's teardown touches.
	for sid := 1; sid <= 0xFFFF; sid++ {
		tun.sessions[uint16(sid)] = &Session{
			tunnel: tun, logger: zap.NewNop(), localSessionID: uint16(sid),
			closed: make(chan struct{}),
		}
	}
	s, err := tun.CreateSession("crowded", "5551234")
	require.Error(t, err)
	assert.Nil(t, s)
	assert.ErrorContains(t, err, "no free session ID")
}

// ---------------------------------------------------------------------------
// Session handshake failures
// ---------------------------------------------------------------------------

// establishTunnelOverFailingWire is establishTunnel on a writeFailConn that
// lets every write through until the test says otherwise. The handshake runs on
// the schedule of the constants.
func establishTunnelOverFailingWire(t *testing.T) (*Tunnel, *fakeLNS, *writeFailConn) {
	t.Helper()
	f, lacConn := newFakeLNS(t)
	wire := &writeFailConn{Conn: lacConn, allow: unlimitedWrites}
	tun := newTunnel(wire, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	tun.nextSID = 1
	t.Cleanup(tun.Close)
	establishOn(t, tun, f)
	return tun, f, wire
}

// establishOn runs SCCRQ -> SCCRP -> SCCCN -> ZLB for a tunnel that a test
// built on a wire of its own.
func establishOn(t *testing.T, tun *Tunnel, f *fakeLNS) {
	t.Helper()
	errCh := make(chan error, 1)
	go func() { errCh <- tun.Establish() }()
	sccrq := f.mustNextControl(MsgTypeSCCRQ)
	f.send(sccrq.hdr.Ns+1, 0, buildSCCRP(lnsTunnelID))
	scccn := f.mustNextControl(MsgTypeSCCCN)
	f.sendZLB(scccn.hdr.Ns + 1)
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(waitFor):
		t.Fatal("Establish did not return")
	}
}

func TestSessionEstablishReportsASocketThatCannotSendTheICRQ(t *testing.T) {
	tun, _, wire := establishTunnelOverFailingWire(t)

	wire.stopWrites() // the socket goes away with the tunnel already up

	_, err := tun.CreateSession(testSubscriber, "5551234")
	require.Error(t, err)
	assert.ErrorContains(t, err, "send ICRQ")
	assert.Equal(t, 0, tun.SessionCount(), "a call that never left must not stay registered")
}

// An ICRQ that the LNS never acknowledges is retransmitted and then abandoned,
// and with it the control connection: RFC 2661 s5.8 clears the tunnel and every
// session in it when a control message goes unacknowledged through the whole
// schedule. A second call that was already up on the tunnel ends with it, and
// keeps receiving data up to that moment -- data does not prove that the control
// connection works.
func TestSessionEstablishClearsTheTunnelWhenTheICRQIsNeverAcknowledged(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	bystander := establishSession(t, tun, f)
	fastRetries(tun)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()

	first := f.mustNextControl(MsgTypeICRQ)
	f.write(append(EncodeDataHeader(lacTunnelID, bystander.localSessionID), 0xC0, 0x21, 0x09))
	for range tun.ctrlRetries {
		again := f.mustNextControl(MsgTypeICRQ)
		assert.Equal(t, first.raw, again.raw, "an ICRQ retransmission is byte-identical")
	}

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "recv ICRP")
		assert.ErrorIs(t, err, errTunnelClosed, "the caller must be able to tell that the tunnel is gone")
	case <-time.After(waitFor):
		t.Fatal("CreateSession did not give up on the unanswered ICRQ")
	}
	assert.False(t, tun.Alive(), "an unacknowledged ICRQ means the control connection is lost")
	requireSessionGone(t, tun, bystander, 0)
}

// An ICRQ that the LNS acknowledged and then never answered is a different
// case: the control connection carried the message, so it works, and one call
// that the LNS sat on must not take the other subscribers down.
func TestSessionEstablishKeepsTheTunnelWhenTheICRQWasAcknowledged(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	bystander := establishSession(t, tun, f)
	slowSchedule(tun)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()

	icrq := f.mustNextControl(MsgTypeICRQ)
	f.sendZLB(icrq.hdr.Ns + 1)

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "recv ICRP")
		assert.ErrorIs(t, err, errControlTimeout)
		assert.NotErrorIs(t, err, errTunnelClosed)
	case <-time.After(slowScheduleWait):
		t.Fatal("CreateSession did not give up on the unanswered ICRQ")
	}
	assert.True(t, tun.Alive(), "one failed call does not take the control connection down")
	assert.Equal(t, 1, tun.SessionCount(), "the failed call is deregistered and the other one stays")
	assert.False(t, sessionIsClosed(bystander))
}

// The Assigned Session ID is two octets (RFC 2661 s4.4.4). Anything else is not
// a session ID we can address, so the call fails rather than proceeding with a
// guess.
//
// Nothing in this test must time out, so the call has the schedule of seconds:
// the ICRP has a second to arrive before the ICRQ is sent again.
func TestSessionEstablishRejectsAMalformedAssignedSessionID(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	slowSchedule(tun)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()

	icrq := f.mustNextControl(MsgTypeICRQ)
	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)

	bad := append(EncodeUint16AVP(AVPMessageType, MsgTypeICRP),
		EncodeAVP(AVPAssignedSessionID, []byte{0x01})...)
	f.send(icrq.hdr.Ns+1, localSID, bad)

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrBadAVP,
			"the call must fail on the malformed AVP, not stumble on to the ICCN")
	case <-time.After(waitFor):
		t.Fatal("CreateSession accepted a malformed Assigned Session ID")
	}
	assert.Equal(t, 0, tun.SessionCount())
	// The ICRP is still acknowledged -- it arrived in sequence -- but nothing
	// else may follow: an ICCN would complete a call whose session ID we could
	// not read. A copy of the ICRQ is not such a message: the LAC sends one when
	// the ICRP took a second to arrive.
	for {
		p, ok := f.nextPacket(waitNot)
		if !ok {
			break
		}
		assert.True(t, p.zlb || bytes.Equal(p.raw, icrq.raw),
			"only the ZLB acknowledging the ICRP may follow, got %x", p.raw)
	}
}

// The ICCN completes the call, and an LNS that never acknowledges it has not
// accepted it. Retransmit, then fail -- with the session deregistered.
//
// The call has the schedule of seconds, set before the call starts: the ICRP has
// a second to arrive, and the ICCN is sent again one time before the call gives
// up.
func TestSessionEstablishRetransmitsTheICCNAndThenGivesUp(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	slowSchedule(tun)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()

	icrq := f.mustNextControl(MsgTypeICRQ)
	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)
	f.send(icrq.hdr.Ns+1, localSID, buildICRP(lnsSessionID))

	first := f.mustNextControl(MsgTypeICCN)
	for range tun.ctrlRetries {
		again := f.mustNextControl(MsgTypeICCN)
		assert.Equal(t, first.raw, again.raw, "an ICCN retransmission is byte-identical")
	}

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "ICCN ack")
		assert.ErrorIs(t, err, errTunnelClosed)
	case <-time.After(slowScheduleWait):
		t.Fatal("CreateSession did not give up on the unacknowledged ICCN")
	}
	assert.Equal(t, 0, tun.SessionCount())
	assert.False(t, tun.Alive(),
		"an ICCN that is never acknowledged means the control connection is lost (RFC 2661 s5.8)")
}

func TestSessionEstablishReportsASocketThatCannotSendTheICCN(t *testing.T) {
	tun, f, wire := establishTunnelOverFailingWire(t)

	sessCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		sessCh <- err
	}()

	icrq := f.mustNextControl(MsgTypeICRQ)
	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)

	// The wire dies between the ICRQ and the ICCN: the ZLB acknowledging the
	// ICRP is the last write that gets through.
	wire.setAllowance(1)
	f.send(icrq.hdr.Ns+1, localSID, buildICRP(lnsSessionID))

	select {
	case err := <-sessCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "send ICCN")
	case <-time.After(waitFor):
		t.Fatal("CreateSession did not report the failed ICCN")
	}
}

// ---------------------------------------------------------------------------
// Inbound frames the demux loop must survive
// ---------------------------------------------------------------------------

// A control message whose AVPs decode but carry no Message Type is malformed.
// It must be dropped, not treated as message type zero.
func TestAControlMessageWithNoMessageTypeIsDropped(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	f.drain()

	f.send(uint16(tun.ns.Load()), 0, EncodeStringAVP(AVPHostName, "no-message-type"))
	f.barrier(tun)

	assert.True(t, tun.Alive(), "a malformed control message must not take the tunnel down")
}

// A session whose reader has stopped must not stall the tunnel's demux loop:
// every other subscriber on that LNS shares it. Frames are dropped and counted
// instead, and only the first drop is logged at warn level -- a black-holing
// session would otherwise flood the log at line rate.
func TestAStalledSessionDropsFramesInsteadOfBlockingTheTunnel(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	tun, f := establishTunnel(t, 0)
	s := establishSession(t, tun, f)
	s.logger = zap.New(core)

	full := cap(s.recvCh)
	for range full {
		s.deliverPPP([]byte{0x00, 0x21, 0x45})
	}
	require.Zero(t, s.Dropped(), "nothing may be dropped while there is room")

	for range 3 {
		s.deliverPPP([]byte{0x00, 0x21, 0x45})
	}
	assert.Equal(t, uint64(3), s.Dropped())
	assert.Len(t, logs.FilterLevelExact(zap.WarnLevel).All(), 1,
		"only the first drop is worth a warning")
	assert.Len(t, logs.FilterMessage("L2TP session frame dropped").All(), 2,
		"the rest are debug, so a black-holing session cannot flood the log")

	// The frames that did fit are still there, in order.
	proto, payload, err := recvPPPParts(s)
	require.NoError(t, err)
	assert.Equal(t, uint16(0x0021), proto)
	assert.Equal(t, []byte{0x45}, payload)
}

// Once a session is closed, a frame still in flight for it is discarded rather
// than queued for a reader that will never come back.
func TestAClosedSessionDiscardsFramesStillInFlight(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	s := establishSession(t, tun, f)

	for range cap(s.recvCh) {
		s.deliverPPP([]byte{0x00, 0x21, 0x45})
	}
	s.Close()

	before := s.Dropped()
	s.deliverPPP([]byte{0x00, 0x21, 0x45})
	assert.Equal(t, before, s.Dropped(),
		"a frame for a closed session is not a frame the reader fell behind on")
}

// Both directions refuse work once the session is gone, so a relay that has not
// noticed yet ends rather than blocking on a queue nobody serves.
func TestAClosedSessionRefusesToCarryAnything(t *testing.T) {
	tun, f := establishTunnel(t, 0)
	s := establishSession(t, tun, f)
	s.Close()

	_, err := s.RecvPPP()
	assert.ErrorIs(t, err, errSessionClosed)
	assert.ErrorIs(t, sendPPPParts(s, 0x0021, []byte{0x45}), errSessionClosed)
}

// ---------------------------------------------------------------------------
// Keepalives
// ---------------------------------------------------------------------------

// The HELLO loop is what holds a quiet tunnel open, and a socket that refuses a
// write for a moment must not end it: the receive loop sees no error from a
// write that failed, so nothing else would notice that the keepalive is gone.
// A HELLO that the socket refused was never on the wire and takes no Ns. When
// the socket takes writes again, the next HELLO carries the Ns that the first
// one would have carried, so the LNS sees a sequence with no gap.
func TestHelloLoopGoesOnWhenTheSocketRefusesAWrite(t *testing.T) {
	f, lacConn := newFakeLNS(t)
	wire := &writeFailConn{Conn: lacConn, allow: 0}
	tun := newTunnel(wire, lacTunnelID, "test-lac", nil, 20*time.Millisecond, zap.NewNop())
	tun.remoteTunnelID = lnsTunnelID
	t.Cleanup(tun.Close)

	done := make(chan struct{})
	go func() { defer close(done); tun.helloLoop() }()

	require.Eventually(t, func() bool { return wire.refusals() >= 3 }, waitFor, 5*time.Millisecond,
		"the loop goes on to the next interval after a HELLO that the socket refused")
	select {
	case <-done:
		t.Fatal("the HELLO loop ended on a write that the socket refused")
	default:
	}

	wire.setAllowance(unlimitedWrites)
	hello := f.mustNextControl(MsgTypeHello)
	assert.Equal(t, uint16(0), hello.hdr.Ns, "a HELLO that was never on the wire used no Ns")

	tun.Close()
	select {
	case <-done:
	case <-time.After(waitFor):
		t.Fatal("the HELLO loop outlived its tunnel")
	}
}

// A message that the socket refuses on its first transmission gives its Ns
// back, whatever the message is, and the caller gets the error of the socket.
// The next message takes that Ns.
func TestAMessageThatTheSocketRefusesTakesNoNs(t *testing.T) {
	tun, f, wire := establishTunnelOverFailingWire(t)
	next := uint16(tun.ns.Load())

	wire.stopWrites()
	pkt, _, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.ErrorIs(t, err, errWireGone)
	assert.Nil(t, pkt, "there is no packet to send again")
	assert.Equal(t, uint32(next), tun.ns.Load(), "the Ns of the refused message is free again")

	wire.setAllowance(unlimitedWrites)
	_, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	assert.Equal(t, next, ns)
	hello := f.mustNextControl(MsgTypeHello)
	assert.Equal(t, next, hello.hdr.Ns, "the LNS sees the Ns that follows the last one it got")
}

// A retransmission that the socket refuses is one transmission that was lost,
// and not the end of the message: the schedule goes on, and its end decides.
// Here the socket takes the first transmission of a HELLO and refuses every
// later write, so the schedule ends with nothing acknowledged and the tunnel is
// cleared. The tunnel must not stay up with a message that nothing sends again.
func TestARefusedRetransmissionCountsAsLostAndTheScheduleDecides(t *testing.T) {
	tun, f, wire := establishTunnelOverFailingWire(t)
	s := establishSession(t, tun, f)
	fastRetries(tun)

	wire.setAllowance(1)
	pkt, ns, err := tun.sendFirstControl(tun.remoteTunnelID, 0, BuildHello())
	require.NoError(t, err)
	f.mustNextControl(MsgTypeHello)

	done := make(chan error, 1)
	go func() { done <- tun.retransmitUntilAcked("HELLO", pkt, ns) }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, errTunnelClosed)
		assert.ErrorContains(t, err, clearedText)
		assert.NotErrorIs(t, err, errWireGone, "the error of the socket does not end the retransmission")
	case <-time.After(waitFor):
		t.Fatal("the retransmission did not end")
	}
	assert.GreaterOrEqual(t, wire.refusals(), fastRetryCount, "every retransmission of the schedule was tried")
	assert.False(t, tun.Alive())
	requireSessionGone(t, tun, s, 0)
}

// The same rule for the ICRQ of a call: the socket takes the first
// transmission and refuses the others. The call does not fail with the error of
// the socket; it runs its schedule, and the unacknowledged ICRQ clears the
// tunnel (RFC 2661 s5.8).
func TestARefusedICRQRetransmissionDoesNotEndTheCall(t *testing.T) {
	tun, f, wire := establishTunnelOverFailingWire(t)
	bystander := establishSession(t, tun, f)
	fastRetries(tun)

	wire.setAllowance(1)
	_, err := tun.CreateSession(testSubscriber, "5551234")
	require.Error(t, err)
	assert.ErrorContains(t, err, "recv ICRP")
	assert.ErrorIs(t, err, errTunnelClosed)
	assert.NotErrorIs(t, err, errWireGone)
	assert.GreaterOrEqual(t, wire.refusals(), fastRetryCount)
	assert.False(t, tun.Alive())
	requireSessionGone(t, tun, bystander, 0)
}

// And for the ICCN: the socket takes the ZLB for the ICRP and the first
// transmission of the ICCN, and refuses the others. The call has the schedule
// of seconds, set before the call starts.
func TestARefusedICCNRetransmissionDoesNotEndTheCall(t *testing.T) {
	tun, f, wire := establishTunnelOverFailingWire(t)
	slowSchedule(tun)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()
	icrq := f.mustNextControl(MsgTypeICRQ)
	localSID, err := AVPUint16(FindAVP(icrq.avps, 0, AVPAssignedSessionID))
	require.NoError(t, err)

	wire.setAllowance(2)
	f.send(icrq.hdr.Ns+1, localSID, buildICRP(lnsSessionID))
	f.mustNextControl(MsgTypeICCN)

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.ErrorContains(t, err, "ICCN ack")
		assert.ErrorIs(t, err, errTunnelClosed)
		assert.NotErrorIs(t, err, errWireGone)
	case <-time.After(slowScheduleWait):
		t.Fatal("CreateSession did not give up on the unacknowledged ICCN")
	}
	assert.GreaterOrEqual(t, wire.refusals(), tun.ctrlRetries)
	assert.False(t, tun.Alive())
}

// ---------------------------------------------------------------------------
// TunnelManager
// ---------------------------------------------------------------------------

func TestCreateSessionReportsAnLNSItCannotDial(t *testing.T) {
	m := newTestManager(t)
	s, err := m.CreateSession("no-port-here", "", "someone", "5551234")
	require.Error(t, err)
	assert.Nil(t, s)
	assert.ErrorContains(t, err, "dial LNS")
	assert.Zero(t, tunnelCount(m), "a tunnel that never dialled must not be cached")
}

// A LAC configured with a tunnel secret requires the LNS to prove it holds the
// same one (RFC 2661 s5.1.1). An LNS that answers the SCCRQ without a Challenge
// Response has not, so the tunnel must not come up -- silently continuing would
// send subscriber traffic to an unauthenticated peer.
func TestCreateSessionRefusesAnLNSThatDoesNotAnswerTheChallenge(t *testing.T) {
	lns := newUDPLNS(t)
	m := newTestManager(t)

	s, err := m.CreateSession(lns.addr, "shared-secret", "someone", "5551234")
	require.Error(t, err)
	assert.Nil(t, s)
	assert.ErrorContains(t, err, "establish tunnel")
	assert.ErrorContains(t, err, "challenge")
	assert.Zero(t, tunnelCount(m), "a tunnel that failed to authenticate must not be cached")
}

// An LNS that takes the tunnel but refuses the call must fail that subscriber
// and nothing else: the control connection stays up for everyone already on it,
// and the refusal reaches the caller with the Result Code the LNS gave.
func TestCreateSessionReportsACallTheLNSRefuses(t *testing.T) {
	lns := newUDPLNS(t)
	m := newTestManager(t)
	established := mustCreateSession(t, m, lns)
	t.Cleanup(established.Close)

	lns.mu.Lock()
	lns.refuseCalls = true
	lns.mu.Unlock()

	s, err := m.CreateSession(lns.addr, "", "unwanted", "5551234")
	require.Error(t, err)
	assert.Nil(t, s)
	assert.ErrorContains(t, err, "create session to "+lns.addr)
	assert.ErrorContains(t, err, "CDN")
	var refused *CallRefusedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, CallRefusedError{Result: 2, Code: 0, Message: "no capacity"}, *refused)
	assert.Equal(t, 1, tunnelCount(m), "the tunnel carries another call and stays up")
	assert.True(t, established.tunnel.Alive())

	lns.mu.Lock()
	lns.refuseCalls = false
	lns.mu.Unlock()
	next := mustCreateSession(t, m, lns)
	t.Cleanup(next.Close)
	assert.Same(t, established.tunnel, next.tunnel, "and the next call rides the same tunnel")
}

// A refused call on a tunnel that carries nothing else leaves a control
// connection with no session, and a tunnel is otherwise torn down only by its
// last session ending. The manager closes it, so that the LNS does not hold one
// idle tunnel for each call it refused.
func TestCreateSessionClosesATunnelLeftEmptyByARefusedCall(t *testing.T) {
	lns := newUDPLNS(t)
	lns.mu.Lock()
	lns.refuseCalls = true
	lns.mu.Unlock()
	m := newTestManager(t)

	_, err := m.CreateSession(lns.addr, "", "unwanted", "5551234")
	var refused *CallRefusedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, 0, tunnelCount(m), "the empty tunnel is not kept")
	assert.Eventually(t, func() bool {
		_, stopCCNs, _ := lns.counts()
		return stopCCNs == 1
	}, waitFor, 5*time.Millisecond, "the LNS is told that the control connection is going away")

	lns.mu.Lock()
	lns.refuseCalls = false
	lns.mu.Unlock()
	next := mustCreateSession(t, m, lns)
	t.Cleanup(next.Close)
	sccrqs, _, _ := lns.counts()
	assert.Equal(t, 2, sccrqs, "the next call sets up a tunnel of its own")
}

// Tunnel IDs are 16 bits and the allocator simply counts, so it wraps. Zero is
// reserved for a tunnel that has not been assigned one yet, so the counter must
// skip it.
func TestTunnelIDAllocationSkipsZeroOnWraparound(t *testing.T) {
	lns := newUDPLNS(t)
	m := newTestManager(t)
	m.mu.Lock()
	m.nextTID = 0xFFFF
	m.mu.Unlock()

	s := mustCreateSession(t, m, lns)
	t.Cleanup(s.Close)

	assert.Equal(t, uint16(0xFFFF), s.tunnel.localTunnelID)
	m.mu.Lock()
	next := m.nextTID
	m.mu.Unlock()
	assert.Equal(t, uint16(1), next, "0 addresses an unassigned tunnel and must never be handed out")
}

// Two subscribers arriving at once for the same LNS share one handshake: the
// second waits for the set-up the first one started and does not send an SCCRQ
// of its own. A second control connection to the same LNS would have to be torn
// down again, with a StopCCN the LNS has to process for nothing.
func TestConcurrentTunnelSetupToOneLNSKeepsOneTunnel(t *testing.T) {
	lns := newUDPLNS(t)
	m := newTestManager(t)

	arrived, release := lns.holdSCCRQ()

	type result struct {
		s   *Session
		err error
	}
	firstCh := make(chan result, 1)
	go func() {
		s, err := m.CreateSession(lns.addr, "", "subscriber-a", "5550001")
		firstCh <- result{s, err}
	}()

	select {
	case <-arrived:
	case <-time.After(waitFor):
		t.Fatal("the first SCCRQ never reached the LNS")
	}

	secondCh := make(chan result, 1)
	go func() {
		s, err := m.CreateSession(lns.addr, "", "subscriber-b", "5550002")
		secondCh <- result{s, err}
	}()

	select {
	case <-secondCh:
		t.Fatal("the second call finished while the only handshake was still parked")
	case <-time.After(waitNot):
	}
	sccrqs, _, _ := lns.counts()
	require.Equal(t, 0, sccrqs, "the parked SCCRQ is the only one, and it is not answered yet")

	release()
	var first, second result
	for _, got := range []struct {
		ch  chan result
		out *result
	}{{firstCh, &first}, {secondCh, &second}} {
		select {
		case *got.out = <-got.ch:
		case <-time.After(waitFor):
			t.Fatal("a call never finished after the handshake was released")
		}
	}
	require.NoError(t, first.err)
	require.NoError(t, second.err)
	t.Cleanup(first.s.Close)
	t.Cleanup(second.s.Close)

	assert.Equal(t, 1, tunnelCount(m))
	assert.Same(t, first.s.tunnel, second.s.tunnel, "both calls ride the one tunnel")
	assert.Equal(t, 2, first.s.tunnel.SessionCount())
	sccrqs, stopCCNs, _ := lns.counts()
	assert.Equal(t, 1, sccrqs, "one handshake served both callers")
	assert.Equal(t, 0, stopCCNs, "and no second tunnel had to be thrown away")
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

// A refusal is only useful if it says why. An operator whose hostname or secret
// does not match what the LNS expects gets one of these and nothing else.
func TestDescribeResultCode(t *testing.T) {
	rc := func(result, errCode uint16, msg string) []AVP {
		v := make([]byte, 4+len(msg))
		v[0], v[1] = byte(result>>8), byte(result)
		v[2], v[3] = byte(errCode>>8), byte(errCode)
		copy(v[4:], msg)
		avps, err := DecodeAVPs(EncodeAVP(AVPResultCode, v))
		require.NoError(t, err)
		return avps
	}

	assert.Equal(t, `result=4 (not authorized) message="no such tunnel"`,
		describeResultCode(rc(4, 0, "no such tunnel")))
	assert.Equal(t, "result=2 (general error) error=6",
		describeResultCode(rc(2, 6, "")))
	assert.Equal(t, "result=5 (unsupported protocol version)",
		describeResultCode(rc(5, 0, "")))
	assert.Equal(t, "result=7", describeResultCode(rc(7, 0, "")),
		"a code with no name still has to be reported, not swallowed")

	avps, err := DecodeAVPs(EncodeUint16AVP(AVPMessageType, MsgTypeStopCCN))
	require.NoError(t, err)
	assert.Equal(t, "no Result Code given", describeResultCode(avps),
		"the AVP is mandatory in a StopCCN, but a peer that omits it must not "+
			"produce an error message that looks like it said something")
}
