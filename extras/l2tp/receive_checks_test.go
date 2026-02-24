package l2tp

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// What the receive path accepts.
//
// The socket of a tunnel is connected, so the system delivers only packets from
// the address and port of the LNS. These tests are about what is checked after
// that: the tunnel ID of every packet, the form of every AVP, and where the IDs
// of a tunnel and of its sessions start.

const (
	foreignDropMessage = "L2TP packet for a different tunnel ID dropped"
	foreignTunnelID    = lacTunnelID + 1
)

// establishObservedTunnel is establishTunnel with a logger that the test can
// read. Its session IDs start at the same fixed value.
func establishObservedTunnel(t *testing.T) (*Tunnel, *fakeLNS, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.DebugLevel)
	f, lacConn := newFakeLNS(t)
	tun := newTunnel(lacConn, lacTunnelID, "test-lac", nil, 0, zap.New(core))
	tun.nextSID = 1
	t.Cleanup(tun.Close)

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
	return tun, f, logs
}

// nextNs returns the Ns of the next control message of the fake LNS, without
// using it up.
func (f *fakeLNS) nextNs() uint16 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ns
}

func recvFrame(t *testing.T, s *Session) []byte {
	t.Helper()
	type result struct {
		frame []byte
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		frame, err := s.RecvPPP()
		ch <- result{frame, err}
	}()
	select {
	case r := <-ch:
		require.NoError(t, r.err)
		return r.frame
	case <-time.After(waitFor):
		t.Fatal("no PPP frame reached the session")
		return nil
	}
}

// A data message reaches a session only under the tunnel ID that the LAC
// assigned. One under another ID is dropped, the tunnel stays up, and the first
// such packet is reported at Warn and the later ones at Debug.
func TestDataForADifferentTunnelIDIsDropped(t *testing.T) {
	tun, f, logs := establishObservedTunnel(t)
	s := establishSession(t, tun, f)

	forged := []byte{0x00, 0x21, 0xDE, 0xAD}
	genuine := []byte{0x00, 0x21, 0xBE, 0xEF}
	f.write(append(EncodeDataHeader(foreignTunnelID, s.localSessionID), forged...))
	f.write(append(EncodeDataHeader(lacTunnelID, s.localSessionID), genuine...))

	assert.Equal(t, genuine, recvFrame(t, s), "only the frame under the right tunnel ID is delivered")
	assert.True(t, tun.Alive())
	assert.Equal(t, uint64(1), tun.foreignDropped.Load())

	warned := logs.FilterMessage(foreignDropMessage).FilterLevelExact(zapcore.WarnLevel).All()
	require.Len(t, warned, 1)
	assert.EqualValues(t, lacTunnelID, warned[0].ContextMap()["tunnelID"])
	assert.EqualValues(t, foreignTunnelID, warned[0].ContextMap()["got"])

	f.write(append(EncodeDataHeader(foreignTunnelID, s.localSessionID), forged...))
	f.write(append(EncodeDataHeader(lacTunnelID, s.localSessionID), genuine...))
	assert.Equal(t, genuine, recvFrame(t, s))
	assert.Equal(t, uint64(2), tun.foreignDropped.Load())
	assert.Equal(t, 1, logs.FilterMessage(foreignDropMessage).FilterLevelExact(zapcore.WarnLevel).Len(),
		"one warning for each tunnel")
	assert.Equal(t, 1, logs.FilterMessage(foreignDropMessage).FilterLevelExact(zapcore.DebugLevel).Len())
}

// A StopCCN clears a tunnel and every session in it, so it is the control
// message that a sender who is not the LNS would most like to forge. Under
// another tunnel ID it is dropped before the sequence numbers are looked at:
// nothing is acknowledged and nothing is cleared. The same message under the
// right ID closes the tunnel.
func TestStopCCNForADifferentTunnelIDIsDropped(t *testing.T) {
	tun, f, _ := establishObservedTunnel(t)
	s := establishSession(t, tun, f)
	f.drain()

	nrBefore := tun.nr.Load()
	payload := BuildStopCCN(lnsTunnelID, 1, 0, "cleared")
	forged := append(EncodeControlHeader(foreignTunnelID, 0, f.nextNs(), uint16(tun.ns.Load()), len(payload)), payload...)
	f.write(forged)
	f.assertSilent("a packet for another tunnel must not be acknowledged")

	f.barrier(tun)
	assert.True(t, tun.Alive(), "the tunnel is still up")
	assert.Equal(t, 1, tun.SessionCount(), "and so is its session")
	assert.False(t, s.EndedByLNS())
	assert.Equal(t, nrBefore+1, tun.nr.Load(), "only the Hello moved Nr: the forged message used no sequence number")
	assert.Equal(t, uint64(1), tun.foreignDropped.Load())

	f.send(uint16(tun.ns.Load()), 0, payload)
	require.Eventually(t, func() bool { return !tun.Alive() }, waitFor, 5*time.Millisecond,
		"a StopCCN under the right tunnel ID closes the tunnel")
}

// scriptedConn is the LAC side of a wire on which the reads are fixed. Each
// Read returns the next packet of the script. When the script is used up, a
// Read fails at once with a time-out, or with thenBlock it waits for Close.
// Writes are kept, as timeoutConn keeps them.
//
// A handshake against it needs no fake LNS and no clock for what it receives:
// the packets arrive in the order of the script, each one after the tunnel has
// dealt with the one before it.
type scriptedConn struct {
	timeoutConn
	scriptMu  sync.Mutex
	script    [][]byte
	thenBlock bool
	done      chan struct{}
	closeOnce sync.Once
}

func newScriptedConn(thenBlock bool, script ...[]byte) *scriptedConn {
	return &scriptedConn{script: script, thenBlock: thenBlock, done: make(chan struct{})}
}

func (c *scriptedConn) Read(b []byte) (int, error) {
	c.scriptMu.Lock()
	if len(c.script) > 0 {
		n := copy(b, c.script[0])
		c.script = c.script[1:]
		c.scriptMu.Unlock()
		return n, nil
	}
	c.scriptMu.Unlock()
	if !c.thenBlock {
		return 0, fakeTimeoutError{}
	}
	<-c.done
	return 0, net.ErrClosed
}

func (c *scriptedConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.timeoutConn.Close()
}

// sentOfType returns the control messages of one type among the packets that
// the LAC wrote, in the order of the writes.
func (c *scriptedConn) sentOfType(t *testing.T, want uint16) [][]byte {
	t.Helper()
	var out [][]byte
	for _, pkt := range c.sent() {
		hdr, off, err := DecodeHeader(pkt)
		require.NoError(t, err)
		if !hdr.IsControl || off >= len(pkt) {
			continue
		}
		avps, err := DecodeAVPs(pkt[off:])
		require.NoError(t, err)
		msgType, err := GetMessageType(avps)
		require.NoError(t, err)
		if msgType == want {
			out = append(out, pkt)
		}
	}
	return out
}

// fromLNS builds a control message as the LNS sends it to the LAC, under the
// tunnel ID that the LAC assigned.
func fromLNS(ns, nr, session uint16, payload []byte) []byte {
	return append(EncodeControlHeader(lacTunnelID, session, ns, nr, len(payload)), payload...)
}

// hide returns a copy of an encoded AVP with the H bit set.
func hide(avp []byte) []byte {
	out := append([]byte(nil), avp...)
	out[0] |= byte(avpHiddenBit >> 8)
	return out
}

// The tunnel ID check can hide a refusal. An LNS that answers the SCCRQ with a
// StopCCN under an ID that the LAC did not assign is seen as silence, so the
// time-out error must say that packets were dropped and for which ID. Without
// that the operator has "i/o timeout" and nothing to act on.
func TestEstablishTimeoutReportsPacketsDroppedForTheirTunnelID(t *testing.T) {
	refusal := BuildStopCCN(lnsTunnelID, 4, 0, "not authorised")

	t.Run("under another tunnel ID", func(t *testing.T) {
		conn := newScriptedConn(false, append(EncodeControlHeader(0x0BAD, 0, 0, 1, len(refusal)), refusal...))
		tun := newTunnel(conn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
		fastRetries(tun)

		err := tun.Establish()
		require.Error(t, err)
		assert.ErrorContains(t, err, "recv SCCRP")
		assert.ErrorContains(t, err, "(after 2 retries)")
		assert.ErrorContains(t, err, fmt.Sprintf("(packets dropped for a different tunnel ID: 1, last ID %d)", 0x0BAD))
		assert.NotContains(t, err.Error(), "not authorised", "the dropped message is not interpreted")
		assert.False(t, tun.Alive())
		assert.Zero(t, tun.nr.Load(), "the dropped message used no sequence number")
		assert.Len(t, conn.sentOfType(t, MsgTypeSCCRQ), tun.ctrlRetries+1,
			"the SCCRQ went through its whole schedule: the dropped message was not an answer")
	})

	t.Run("under the assigned tunnel ID", func(t *testing.T) {
		f, lacConn := newFakeLNS(t)
		tun := newTunnel(lacConn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())

		errCh := make(chan error, 1)
		go func() { errCh <- tun.Establish() }()
		sccrq := f.mustNextControl(MsgTypeSCCRQ)
		f.send(sccrq.hdr.Ns+1, 0, refusal)

		select {
		case err := <-errCh:
			require.Error(t, err)
			assert.ErrorContains(t, err, "LNS rejected tunnel with StopCCN")
			assert.ErrorContains(t, err, "result=4 (not authorized)")
			assert.NotContains(t, err.Error(), "different tunnel ID")
		case <-time.After(waitFor):
			t.Fatal("Establish did not return")
		}
	})
}

// A control message with a hidden AVP cannot be read, because AVP hiding is not
// implemented. It is acknowledged, as the sequence rules require, and then
// dropped; the drop must be visible, or a call to an LNS that hides AVPs fails
// by time-out with no cause in the log.
func TestAControlMessageWithAHiddenAVPIsReportedAtWarn(t *testing.T) {
	tun, f, logs := establishObservedTunnel(t)

	hidden := EncodeUint16AVP(AVPAssignedSessionID, 0x1234)
	hidden[0] |= 0x40
	payload := append(EncodeUint16AVP(AVPMessageType, MsgTypeICRP), hidden...)
	f.send(uint16(tun.ns.Load()), 0, payload)
	zlb := f.mustNextPacket()
	require.True(t, zlb.zlb, "the message is acknowledged before its AVPs are read")
	f.barrier(tun)

	entries := logs.FilterMessage("failed to decode control AVPs").All()
	require.Len(t, entries, 1)
	assert.Equal(t, zapcore.WarnLevel, entries[0].Level)
	assert.EqualValues(t, lacTunnelID, entries[0].ContextMap()["tunnelID"])
	assert.Contains(t, entries[0].ContextMap()["error"], "AVP hiding is not supported")
	assert.True(t, tun.Alive(), "one unreadable message does not end the tunnel")
}

const hiddenLeftOutMessage = "hidden AVPs of a control message were left out"

// hideAVPs returns a copy of a control message payload in which every AVP of
// one type has the H bit set.
func hideAVPs(t *testing.T, payload []byte, attrType uint16) []byte {
	t.Helper()
	out := append([]byte(nil), payload...)
	found := false
	for off := 0; off+6 <= len(out); {
		length := int(binary.BigEndian.Uint16(out[off:off+2]) & 0x03FF)
		require.GreaterOrEqual(t, length, 6, "the payload is not a list of AVPs")
		if binary.BigEndian.Uint16(out[off+4:off+6]) == attrType {
			out[off] |= byte(avpHiddenBit >> 8)
			found = true
		}
		off += length
	}
	require.True(t, found, "the payload has no AVP of type %d", attrType)
	return out
}

// A CDN says that the LNS released a call. The LAC acknowledged it before it
// read the AVPs, so the LNS does not send it again: a CDN that is dropped for a
// hidden AVP leaves a session that the LNS does not have. The header says which
// call is meant, so the call is cleared from the header and from the AVPs that
// are not hidden. A hidden AVP is never read: a hidden Result Code gives no
// reason, and a hidden Assigned Session ID finds no session.
func TestACDNWithAHiddenAVPStillClearsItsCall(t *testing.T) {
	t.Run("the Assigned Session ID is hidden", func(t *testing.T) {
		tun, f, logs := establishObservedTunnel(t)
		s := establishSession(t, tun, f)

		payload := hideAVPs(t, BuildCDN(lnsSessionID, 3, 0, "administrative"), AVPAssignedSessionID)
		f.send(uint16(tun.ns.Load()), s.localSessionID, payload)
		requireSessionGone(t, tun, s, 0)

		assert.True(t, s.EndedByLNS())
		result, errCode, msg := s.CloseReason()
		assert.Equal(t, uint16(3), result, "the Result Code is not hidden and is read")
		assert.Zero(t, errCode)
		assert.Equal(t, "administrative", msg)
		assert.True(t, tun.Alive(), "a CDN never takes the tunnel with it")

		entries := logs.FilterMessage(hiddenLeftOutMessage).All()
		require.Len(t, entries, 1)
		assert.Equal(t, zapcore.WarnLevel, entries[0].Level)
		assert.EqualValues(t, MsgTypeCDN, entries[0].ContextMap()["type"])
		assert.Contains(t, entries[0].ContextMap()["error"], "hidden AVP type 14, AVP hiding is not supported")
		assert.Zero(t, logs.FilterMessage("failed to decode control AVPs").Len())
	})

	t.Run("the Result Code is hidden", func(t *testing.T) {
		tun, f, _ := establishObservedTunnel(t)
		s := establishSession(t, tun, f)

		payload := hideAVPs(t, BuildCDN(lnsSessionID, 3, 7, "administrative"), AVPResultCode)
		f.send(uint16(tun.ns.Load()), s.localSessionID, payload)
		requireSessionGone(t, tun, s, 0)

		assert.True(t, s.EndedByLNS())
		result, errCode, msg := s.CloseReason()
		assert.Zero(t, result, "a hidden Result Code is not read")
		assert.Zero(t, errCode)
		assert.Empty(t, msg)
	})

	t.Run("a hidden Assigned Session ID does not find the session", func(t *testing.T) {
		tun, f, logs := establishObservedTunnel(t)
		s := establishSession(t, tun, f)
		f.drain()

		payload := hideAVPs(t, BuildCDN(lnsSessionID, 3, 0, "administrative"), AVPAssignedSessionID)
		f.send(uint16(tun.ns.Load()), 0, payload)
		zlb := f.mustNextPacket()
		require.True(t, zlb.zlb)
		f.barrier(tun)

		assert.False(t, sessionIsClosed(s), "the header names no session and the hidden ID is not read")
		assert.Equal(t, 1, tun.SessionCount())
		assert.Equal(t, 1, logs.FilterMessage(hiddenLeftOutMessage).Len())
		assert.Equal(t, 1, logs.FilterMessage("CDN for an unknown session").Len())
	})
}

// A StopCCN with a hidden AVP still ends the tunnel and every session in it,
// for the same reason: the LNS has released the control connection and sends
// the message once.
func TestAStopCCNWithAHiddenAVPStillClearsTheTunnel(t *testing.T) {
	tun, f, logs := establishObservedTunnel(t)
	s := establishSession(t, tun, f)

	payload := hideAVPs(t, BuildStopCCN(lnsTunnelID, 6, 0, "shutting down"), AVPAssignedTunnelID)
	f.send(uint16(tun.ns.Load()), 0, payload)
	require.Eventually(t, func() bool { return !tun.Alive() }, waitFor, 5*time.Millisecond,
		"a StopCCN with a hidden AVP closes the tunnel")
	requireSessionGone(t, tun, s, 0)

	result, errCode, msg := s.CloseReason()
	assert.Equal(t, uint16(6), result, "the sessions get the reason from the Result Code, which is not hidden")
	assert.Zero(t, errCode)
	assert.Equal(t, "shutting down", msg)

	entries := logs.FilterMessage(hiddenLeftOutMessage).All()
	require.Len(t, entries, 1)
	assert.EqualValues(t, MsgTypeStopCCN, entries[0].ContextMap()["type"])
	assert.Equal(t, 1, logs.FilterMessage("received StopCCN from LNS").Len())
}

// A CDN in answer to an ICRQ is the refusal of the call. With a hidden AVP it
// is still the answer: the call fails at once with the Result Code, and does
// not wait through the retransmission schedule for an answer that was already
// given.
func TestACDNWithAHiddenAVPRefusesTheCallAtOnce(t *testing.T) {
	tun, f, _ := establishObservedTunnel(t)

	errCh := make(chan error, 1)
	go func() {
		_, err := tun.CreateSession(testSubscriber, "5551234")
		errCh <- err
	}()

	icrq := f.mustNextControl(MsgTypeICRQ)
	sidAVP := FindAVP(icrq.avps, 0, AVPAssignedSessionID)
	require.NotNil(t, sidAVP)
	localSID, err := AVPUint16(sidAVP)
	require.NoError(t, err)
	f.send(icrq.hdr.Ns+1, localSID, hideAVPs(t, BuildCDN(0, 2, 4, "no capacity"), AVPAssignedSessionID))

	select {
	case err := <-errCh:
		var refused *CallRefusedError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, CallRefusedError{Result: 2, Code: 4, Message: "no capacity"}, *refused)
	case <-time.After(waitFor):
		t.Fatal("the call waited for an answer that the LNS had already given")
	}
	assert.True(t, tun.Alive())
	assert.Zero(t, tun.SessionCount())
}

// An SCCRP with a hidden AVP is not an answer that can be used: one of its
// values cannot be read, and the tunnel is not set up from the others. The
// handshake ends with the cause, and not with a time-out.
func TestEstablishRefusesAnSCCRPWithAHiddenAVP(t *testing.T) {
	sccrp := buildSCCRP(lnsTunnelID, hide(EncodeAVP(AVPChallenge, bytes.Repeat([]byte{0xAB}, 16))))
	conn := newScriptedConn(false, fromLNS(0, 1, 0, sccrp))
	tun := newTunnel(conn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	fastRetries(tun)

	err := tun.Establish()
	require.ErrorIs(t, err, ErrBadAVP)
	assert.ErrorContains(t, err, "recv SCCRP")
	assert.ErrorContains(t, err, "hidden AVP type 11, AVP hiding is not supported")
	assert.NotContains(t, err.Error(), "retries", "the answer arrived: there is nothing to send again")
	assert.False(t, tun.Alive())
	assert.Zero(t, tun.remoteTunnelID, "no ID is taken from a message that is refused")
	assert.Len(t, conn.sentOfType(t, MsgTypeSCCRQ), 1)
	assert.Empty(t, conn.sentOfType(t, MsgTypeSCCCN))
}

// A StopCCN in answer to the SCCRQ is the refusal of the tunnel, and with a
// hidden AVP it is still reported as that refusal.
func TestEstablishReportsAStopCCNWithAHiddenAVP(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hidden   uint16
		wantText string
	}{
		{"the Assigned Tunnel ID is hidden", AVPAssignedTunnelID, `result=4 (not authorized) message="not authorised"`},
		{"the Result Code is hidden", AVPResultCode, "no Result Code given"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refusal := hideAVPs(t, BuildStopCCN(lnsTunnelID, 4, 0, "not authorised"), tc.hidden)
			conn := newScriptedConn(false, fromLNS(0, 1, 0, refusal))
			tun := newTunnel(conn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
			fastRetries(tun)

			err := tun.Establish()
			require.Error(t, err)
			assert.ErrorContains(t, err, "LNS rejected tunnel with StopCCN: "+tc.wantText)
			assert.False(t, tun.Alive())
			assert.Len(t, conn.sentOfType(t, MsgTypeSCCRQ), 1, "a refusal is an answer")
		})
	}
}

// An LNS that answers the SCCRQ and never acknowledges the SCCCN ends the
// handshake by time-out. When a packet was dropped for its tunnel ID on the
// way, that error says so too: the acknowledgement can be among what was
// dropped.
func TestSCCCNTimeoutReportsPacketsDroppedForTheirTunnelID(t *testing.T) {
	stray := EncodeControlHeader(foreignTunnelID, 0, 0, 1, 0)
	sccrp := buildSCCRP(lnsTunnelID)
	conn := newScriptedConn(true, stray, fromLNS(0, 1, 0, sccrp))
	tun := newTunnel(conn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	fastRetries(tun)

	err := tun.Establish()
	require.ErrorIs(t, err, errControlTimeout)
	assert.ErrorContains(t, err, "SCCCN ack")
	assert.ErrorContains(t, err, fmt.Sprintf("(packets dropped for a different tunnel ID: 1, last ID %d)", foreignTunnelID))
	assert.False(t, tun.Alive())
	assert.Equal(t, lnsTunnelID, tun.remoteTunnelID, "the SCCRP after the dropped packet was read")

	scccn := conn.sentOfType(t, MsgTypeSCCCN)
	require.Len(t, scccn, tun.ctrlRetries+1, "the SCCCN went through its whole schedule")
	for _, again := range scccn[1:] {
		assert.Equal(t, scccn[0], again, "an SCCCN retransmission is byte-identical")
	}
}

// Without a dropped packet the same time-out has no such note.
func TestSCCCNTimeoutWithoutADroppedPacketHasNoNote(t *testing.T) {
	conn := newScriptedConn(true, fromLNS(0, 1, 0, buildSCCRP(lnsTunnelID)))
	tun := newTunnel(conn, lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	fastRetries(tun)

	err := tun.Establish()
	require.ErrorIs(t, err, errControlTimeout)
	assert.ErrorContains(t, err, "SCCCN ack")
	assert.NotContains(t, err.Error(), "different tunnel ID")
}

// The text of a Result Code comes from the peer. In the log it must not be able
// to start a line of its own or to move the cursor of a terminal.
func TestStopCCNTextIsSanitisedInTheLog(t *testing.T) {
	tun, f, logs := establishObservedTunnel(t)

	f.send(uint16(tun.ns.Load()), 0, BuildStopCCN(lnsTunnelID, 1, 0, "bye\x1b[31m\nforged line"))
	require.Eventually(t, func() bool { return !tun.Alive() }, waitFor, 5*time.Millisecond)

	entries := logs.FilterMessage("received StopCCN from LNS").All()
	require.Len(t, entries, 1)
	text, ok := entries[0].ContextMap()["errorMsg"].(string)
	require.True(t, ok, "the StopCCN line has the text of the Result Code")
	assert.Equal(t, "bye [31m forged line", text)
	assert.False(t, strings.ContainsAny(text, "\x1b\r\n"), "no control character reaches the log: %q", text)
}

// The first frame from the LNS after a call is connected is logged, to show
// that the data channel works. For a CHAP challenge that line has the size and
// the protocol and none of the content, and the frame itself goes on unchanged.
func TestFirstInboundFrameIsLoggedWithoutItsContent(t *testing.T) {
	tun, f, logs := establishObservedTunnel(t)
	s := establishSession(t, tun, f)

	challenge := bytes.Repeat([]byte{0xAB}, 16)
	frame := []byte{0xFF, 0x03, 0xC2, 0x23, 0x01, 0x01, 0x00, 0x1A, 0x10}
	frame = append(frame, challenge...)
	frame = append(frame, "alice"...)
	f.write(append(EncodeDataHeader(lacTunnelID, s.localSessionID), frame...))

	assert.Equal(t, frame, recvFrame(t, s), "the frame is delivered exactly as it arrived")

	entries := logs.FilterMessage("first inbound PPP data after ICCN").All()
	require.Len(t, entries, 1)
	fields := entries[0].ContextMap()
	assert.EqualValues(t, s.localSessionID, fields["sessionID"])
	assert.EqualValues(t, 0xC223, fields["proto"])
	assert.EqualValues(t, len(frame), fields["bytes"])
	assert.NotContains(t, fields, "hex")
	for key, value := range fields {
		text := fmt.Sprint(value)
		assert.NotContains(t, text, hex.EncodeToString(challenge), "field %s holds the challenge", key)
		assert.NotContains(t, text, "alice", "field %s holds the name", key)
	}
}

// The session IDs of a tunnel start after a random value. A data message is
// delivered by session ID, so a fixed start would give a sender who is not on
// the path the ID of the first session of every tunnel.
func TestNewTunnelsStartTheirSessionIDsAtRandomValues(t *testing.T) {
	starts := make(map[uint16]bool)
	for range 16 {
		tun := newTunnel(newDeadWire(), lacTunnelID, "test-lac", nil, 0, zap.NewNop())
		require.NotZero(t, tun.nextSID)
		start := tun.nextSID

		tun.mu.Lock()
		first, ok := tun.allocSessionID()
		tun.mu.Unlock()
		require.True(t, ok)
		require.NotZero(t, first)
		if start == 0xFFFF {
			assert.Equal(t, uint16(1), first)
		} else {
			assert.Equal(t, start+1, first, "the first session follows the random start")
		}
		starts[start] = true
	}
	assert.Greater(t, len(starts), 1, "sixteen tunnels with the same first session ID is not a random start")
}

// After the start the IDs are handed out in sequence. That is what keeps an ID
// from being used again at once: a data message that arrives late for a closed
// session finds no session, and not the next subscriber's.
func TestSessionIDsAreSequentialUniqueAndNeverZero(t *testing.T) {
	tun := newTunnel(newDeadWire(), lacTunnelID, "test-lac", nil, 0, zap.NewNop())
	tun.nextSID = 0xFE00

	seen := make(map[uint16]bool, 1000)
	prev := tun.nextSID
	for i := range 1000 {
		tun.mu.Lock()
		sid, ok := tun.allocSessionID()
		if ok {
			tun.sessions[sid] = &Session{}
		}
		tun.mu.Unlock()

		require.True(t, ok, "allocation %d", i)
		require.NotZero(t, sid, "allocation %d", i)
		require.False(t, seen[sid], "session ID %d was handed out twice", sid)
		want := prev + 1
		if want == 0 {
			want = 1
		}
		require.Equal(t, want, sid, "allocation %d is not the next ID in sequence", i)
		seen[sid] = true
		prev = sid
	}
	assert.Len(t, seen, 1000)
}

// The first tunnel ID of a manager is random for the same reason, and later
// tunnels count on from it.
func TestManagersStartTheirTunnelIDsAtRandomValues(t *testing.T) {
	starts := make(map[uint16]bool)
	for range 16 {
		m := NewTunnelManager("test-lac", 0, zap.NewNop())
		m.mu.Lock()
		start := m.nextTID
		m.mu.Unlock()
		require.NotZero(t, start, "0 addresses a tunnel that has no ID yet")
		starts[start] = true
	}
	assert.Greater(t, len(starts), 1, "sixteen managers with the same first tunnel ID is not a random start")
}

// The ID 0 is never handed out. The source is asked again for as long as it
// gives two zero octets, and the first other value is the ID, in network octet
// order.
func TestNonZeroIDAsksAgainAfterAZero(t *testing.T) {
	draws := [][2]byte{{0x00, 0x00}, {0x00, 0x00}, {0x12, 0x34}, {0xFF, 0xFF}}
	calls := 0
	id := nonZeroID(func(b []byte) {
		require.Len(t, b, 2)
		require.Less(t, calls, len(draws), "the source is asked more often than it must be")
		copy(b, draws[calls][:])
		calls++
	})
	assert.Equal(t, uint16(0x1234), id)
	assert.Equal(t, 3, calls, "two zero draws are refused and the third is used")

	for _, tc := range []struct {
		name string
		draw [2]byte
		want uint16
	}{
		{"the smallest ID", [2]byte{0x00, 0x01}, 0x0001},
		{"a zero octet first", [2]byte{0x00, 0xFF}, 0x00FF},
		{"a zero octet last", [2]byte{0xFF, 0x00}, 0xFF00},
		{"the largest ID", [2]byte{0xFF, 0xFF}, 0xFFFF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := nonZeroID(func(b []byte) {
				copy(b, tc.draw[:])
				calls++
			})
			assert.Equal(t, tc.want, got)
			assert.Equal(t, 1, calls, "a value that is not 0 is used as it is")
		})
	}
}
