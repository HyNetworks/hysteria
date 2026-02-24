package l2tp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"go.uber.org/zap"
)

const (
	maxPacketSize        = 4096
	defaultRecvWindow    = 4
	tunnelSetupTimeout   = 10 * time.Second
	maxCtrlRetries       = 5
	ctrlRetryBaseTimeout = 1 * time.Second
	// fastSetupRetries is the retransmission count, towards an LNS that has a
	// fallback, of the messages that decide whether a subscriber goes to
	// another LNS: SCCRQ, SCCCN, ICRQ and ICCN. With the base of one second it
	// waits 1, 2 and 4 s, so an LNS that does not answer costs a subscriber 7 s
	// and not 35 s.
	fastSetupRetries = 2
	// callGivenUpText is the text of the CDN that clears, at the LNS, a call
	// whose set-up the LAC gave up.
	callGivenUpText = "LAC gave up the call set-up"
)

var (
	errTunnelClosed   = errors.New("l2tp: tunnel closed")
	errControlTimeout = errors.New("l2tp: control response timeout")
)

// CallRefusedError reports that the LNS answered an ICRQ with a CDN. The LNS is
// reachable and gave a verdict on this call, so the Result Code AVP fields
// (RFC 2661 s4.4.2) are kept for the caller to pass on.
type CallRefusedError struct {
	Result  uint16
	Code    uint16
	Message string
}

func (e *CallRefusedError) Error() string {
	out := fmt.Sprintf("LNS rejected session with CDN: result=%d error=%d", e.Result, e.Code)
	if e.Message != "" {
		out += fmt.Sprintf(" message=%q", e.Message)
	}
	return out
}

// Tunnel represents an L2TPv2 tunnel to a single LNS.
type Tunnel struct {
	conn   net.Conn // UDP connection to LNS
	logger *zap.Logger

	localTunnelID  uint16
	remoteTunnelID uint16
	hostname       string
	secret         []byte
	helloInterval  time.Duration

	// Control retransmission schedule (RFC 2661 s5.8), held per tunnel rather
	// than read from the package constants so that tests can drive the
	// retransmit and give-up paths in milliseconds. newTunnel seeds them from
	// the constants.
	//
	// ctrlRetries is the count for the messages that a subscriber waits for
	// (SCCRQ, SCCCN, ICRQ, ICCN); the tunnel manager lowers it to
	// fastSetupRetries for an LNS that has a fallback, and changes nothing else.
	// keepRetries is the count for retransmitUntilAcked, which delivers the
	// messages that no subscriber waits for (HELLO, CDN, and the messages of a
	// call that gave up). It is the full count on every tunnel, so that a HELLO
	// or a CDN costs a tunnel its sessions only after the whole schedule of RFC
	// 2661 s5.8. An ICRQ or an ICCN that is the first message the peer has not
	// acknowledged still clears the tunnel after ctrlRetries, see
	// controlConnectionLost.
	ctrlBase    time.Duration
	ctrlCap     time.Duration
	ctrlRetries int
	keepRetries int

	// Sequence numbers for reliable control delivery
	ns atomic.Uint32 // next send sequence number
	nr atomic.Uint32 // next expected receive sequence number

	// Session registry
	mu       sync.RWMutex
	sessions map[uint16]*Session
	nextSID  uint16

	// Serializes all packet writes to prevent interleaving
	writeMu sync.Mutex

	// Peer Nr tracking for reliable delivery of every message that is
	// retransmitted. peerNrCh is closed-and-recreated each time the peer
	// advances Nr.
	peerNrMu sync.Mutex
	peerNr   uint16
	peerNrCh chan struct{}

	// Channels for routing control responses (ICRP/CDN) from recvLoop
	// to session establishment goroutines, keyed by local session ID. The
	// channel of a call that gave up on its ICRQ stays here for withdrawICRQ.
	pendingCtrlMu sync.Mutex
	pendingCtrls  map[uint16]chan controlMsg

	// foreignDropped counts the packets dropped because their header named a
	// tunnel ID that this LAC did not assign, lastForeignID is the ID of the last
	// one, and foreignWarned says that the receive loop has reported the first.
	foreignDropped atomic.Uint64
	lastForeignID  atomic.Uint32
	foreignWarned  atomic.Bool

	// Lifecycle
	closed    chan struct{}
	closeOnce sync.Once
	onClose   func() // callback to manager when tunnel dies
}

type controlMsg struct {
	avps    []AVP
	msgType uint16
}

// nonZeroID returns an identifier from 1 to 65535. fill writes two octets from
// a source into its argument, and is called again for as long as the two are
// both 0: the ID 0 addresses a tunnel or a session that has no ID yet. Each
// other value has the probability that the source gives it.
func nonZeroID(fill func([]byte)) uint16 {
	var b [2]byte
	for {
		fill(b[:])
		if id := binary.BigEndian.Uint16(b[:]); id != 0 {
			return id
		}
	}
}

// randomID returns an identifier from 1 to 65535, each value with the same
// probability, from the cryptographic source of the system.
//
// The first tunnel ID of a manager and the first session ID of each tunnel
// come from here. The later tunnels of a manager count on from its first ID,
// so a tunnel ID is unknown only to a sender that has seen no tunnel of this
// LAC. The first session ID of each tunnel is random by itself, so a sender
// that is not on the path to the LNS cannot know the session ID that a data
// message must carry to be delivered. crypto/rand.Read returns no error: a
// failure of the system source ends the process.
func randomID() uint16 {
	return nonZeroID(func(b []byte) { _, _ = rand.Read(b) })
}

// newTunnel returns a tunnel that is not yet established. Its session IDs
// start after a random value and are then allocated in sequence, so that an ID
// is not used again until the counter has gone round: a data message that
// arrives late for a closed session finds no session and not a new one.
func newTunnel(conn net.Conn, localTID uint16, hostname string, secret []byte, helloInterval time.Duration, logger *zap.Logger) *Tunnel {
	return &Tunnel{
		conn:          conn,
		logger:        logger,
		localTunnelID: localTID,
		hostname:      hostname,
		secret:        secret,
		helloInterval: helloInterval,
		ctrlBase:      ctrlRetryBaseTimeout,
		ctrlCap:       tunnelSetupTimeout,
		ctrlRetries:   maxCtrlRetries,
		keepRetries:   maxCtrlRetries,
		sessions:      make(map[uint16]*Session),
		nextSID:       randomID(),
		peerNrCh:      make(chan struct{}),
		pendingCtrls:  make(map[uint16]chan controlMsg),
		closed:        make(chan struct{}),
	}
}

// dropForeign reports whether a received packet must be dropped because its
// header names a tunnel ID that is not the one this LAC assigned. RFC 2661 s3.1
// makes the Tunnel ID of every message the ID that its recipient assigned, so a
// packet with another value is not part of this control connection. The result
// is the number of such packets so far, this one included, and 0 for a packet
// that is accepted.
//
// The count and the last ID are kept because the check can hide a refusal: an
// LNS that answers an SCCRQ with a StopCCN under another tunnel ID is seen as
// silence, and foreignDropNote puts the two figures in the time-out error.
func (t *Tunnel) dropForeign(hdr Header) uint64 {
	if hdr.Tunnel == t.localTunnelID {
		return 0
	}
	t.lastForeignID.Store(uint32(hdr.Tunnel))
	return t.foreignDropped.Add(1)
}

// foreignDropNote returns the text that a set-up error adds when packets were
// dropped for their tunnel ID, and the empty string when none were.
func (t *Tunnel) foreignDropNote() string {
	dropped := t.foreignDropped.Load()
	if dropped == 0 {
		return ""
	}
	return fmt.Sprintf(" (packets dropped for a different tunnel ID: %d, last ID %d)",
		dropped, t.lastForeignID.Load())
}

// Establish performs the tunnel setup handshake (SCCRQ -> SCCRP -> SCCCN).
//
// A tunnel that fails to establish is closed before the error is returned, so
// Alive() is never true for one that never came up. That matters because Alive()
// is what decides whether a cached tunnel can carry another call: a half-open
// one that still claimed to be alive would be handed to the next subscriber.
func (t *Tunnel) Establish() (err error) {
	defer func() {
		if err != nil {
			// Best effort, and it doubles as telling the LNS: a peer that refused
			// us, or that we refused, is otherwise left holding a control
			// connection until its own timeout expires.
			t.Close()
		}
	}()

	var challenge []byte
	if len(t.secret) > 0 {
		challenge = make([]byte, 16)
		if _, err := rand.Read(challenge); err != nil {
			return fmt.Errorf("generate challenge: %w", err)
		}
	}

	payload := BuildSCCRQ(t.hostname, t.localTunnelID, defaultRecvWindow, challenge)
	pkt, _ := t.buildControl(0, 0, payload)
	t.logger.Debug("sending SCCRQ",
		zap.Uint16("tunnelID", t.localTunnelID),
		zap.String("hostname", t.hostname),
		zap.String("remoteAddr", t.conn.RemoteAddr().String()))

	var avps []AVP
	timeout := t.ctrlBase
	for attempt := 0; ; attempt++ {
		if err := t.resendControl(pkt); err != nil {
			return fmt.Errorf("send SCCRQ: %w", err)
		}
		var err error
		avps, err = t.recvControlDirect(timeout)
		if err == nil {
			break
		}
		if attempt >= t.ctrlRetries {
			return fmt.Errorf("recv SCCRP: %w (after %d retries)%s", err, t.ctrlRetries, t.foreignDropNote())
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			return fmt.Errorf("recv SCCRP: %w", err)
		}
		timeout = min(timeout*2, t.ctrlCap)
		t.logger.Debug("SCCRQ timeout, retransmitting", zap.Int("attempt", attempt+1))
	}

	msgType, err := GetMessageType(avps)
	if err != nil {
		return err
	}
	if msgType == MsgTypeStopCCN {
		// The Result Code is the whole content of a refusal. Without it an
		// operator whose hostname or secret does not match what the LNS expects
		// gets "rejected" and nothing else, and the two look identical.
		return fmt.Errorf("LNS rejected tunnel with StopCCN: %s", describeResultCode(avps))
	}
	if msgType != MsgTypeSCCRP {
		return fmt.Errorf("expected SCCRP, got msg type %d", msgType)
	}

	// Extract Assigned Tunnel ID from SCCRP
	tidAVP := FindAVP(avps, 0, AVPAssignedTunnelID)
	if tidAVP == nil {
		return fmt.Errorf("%w: Assigned Tunnel ID in SCCRP", ErrMissingAVP)
	}
	remoteTID, err := AVPUint16(tidAVP)
	if err != nil {
		return err
	}
	t.remoteTunnelID = remoteTID

	t.logger.Debug("received SCCRP",
		zap.Uint16("remoteTunnelID", remoteTID))

	// Handle tunnel authentication
	var challengeResponse []byte
	if len(t.secret) > 0 {
		// Check for Challenge in SCCRP (LNS may challenge us)
		lnsChallenge := FindAVP(avps, 0, AVPChallenge)
		if lnsChallenge != nil {
			// Respond with MD5(SCCCN_type + secret + LNS_challenge)
			challengeResponse = ComputeChallengeResponse(byte(MsgTypeSCCCN), t.secret, lnsChallenge.Value)
		}

		// Verify LNS's Challenge Response if we sent a challenge
		lnsCR := FindAVP(avps, 0, AVPChallengeResponse)
		if lnsCR == nil {
			return fmt.Errorf("LNS did not respond to our challenge")
		}
		expected := ComputeChallengeResponse(byte(MsgTypeSCCRP), t.secret, challenge)
		if len(lnsCR.Value) != len(expected) {
			return fmt.Errorf("invalid challenge response from LNS")
		}
		for i := range expected {
			if lnsCR.Value[i] != expected[i] {
				return fmt.Errorf("invalid challenge response from LNS")
			}
		}
	}

	// Start recvLoop before sending SCCCN so any piggybacked control
	// payload on the ack packet is properly processed (not dropped).
	go t.recvLoop()
	if t.helloInterval > 0 {
		go t.helloLoop()
	}

	// Send SCCCN reliably: retry until the LNS acknowledges via Nr advance.
	t.logger.Debug("sending SCCCN",
		zap.Uint16("remoteTunnelID", t.remoteTunnelID))
	scccnPayload := BuildSCCCN(challengeResponse)
	scccnPkt, scccnNs, err := t.sendFirstControl(t.remoteTunnelID, 0, scccnPayload)
	if err != nil {
		t.Close()
		return fmt.Errorf("send SCCCN: %w", err)
	}
	{
		timeout := t.ctrlBase
		for attempt := 0; ; attempt++ {
			err := t.waitForPeerAck(scccnNs, timeout)
			if err == nil {
				break
			}
			if attempt >= t.ctrlRetries || !errors.Is(err, errControlTimeout) {
				t.Close()
				return fmt.Errorf("SCCCN ack: %w%s", err, t.foreignDropNote())
			}
			timeout = min(timeout*2, t.ctrlCap)
			t.logger.Debug("SCCCN ack timeout, retransmitting", zap.Int("attempt", attempt+1))
			if err := t.resendControl(scccnPkt); err != nil {
				t.Close()
				return fmt.Errorf("send SCCCN: %w", err)
			}
		}
	}

	t.logger.Debug("tunnel handshake complete")
	return nil
}

// CreateSession creates a new L2TP session on this tunnel.
func (t *Tunnel) CreateSession(subscriber, callingNumber string) (*Session, error) {
	t.mu.Lock()
	// Session ID 0 addresses the tunnel itself, and handing out an ID that is
	// still in use would make the peer's replies ambiguous. A tunnel lives as
	// long as it has calls, so a busy LAC does come round again.
	sid, ok := t.allocSessionID()
	if !ok {
		t.mu.Unlock()
		return nil, errors.New("l2tp: no free session ID in this tunnel")
	}
	s := newSession(t, sid, subscriber, callingNumber)
	t.sessions[sid] = s
	t.mu.Unlock()

	if err := s.establish(); err != nil {
		t.mu.Lock()
		delete(t.sessions, sid)
		t.mu.Unlock()
		return nil, err
	}
	return s, nil
}

// removeSession removes a session from the registry.
// Returns the number of remaining sessions.
// allocSessionID returns an unused non-zero session ID. Caller holds t.mu.
func (t *Tunnel) allocSessionID() (uint16, bool) {
	for i := 0; i < 0x10000; i++ {
		t.nextSID++
		if t.nextSID == 0 {
			t.nextSID = 1
		}
		if _, taken := t.sessions[t.nextSID]; !taken {
			return t.nextSID, true
		}
	}
	return 0, false
}

func (t *Tunnel) removeSession(sid uint16) int {
	t.mu.Lock()
	delete(t.sessions, sid)
	remaining := len(t.sessions)
	t.mu.Unlock()
	return remaining
}

// SessionCount returns the number of active sessions.
func (t *Tunnel) SessionCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.sessions)
}

// Close sends StopCCN and tears down the tunnel.
func (t *Tunnel) Close() {
	t.closeOnce.Do(func() {
		// StopCCN has to leave before the tunnel is marked closed. writePacket
		// short-circuits on t.closed, so closing first would discard it silently,
		// and a peer that is never told the control connection is going away has
		// nothing to act on until its own liveness timer expires. Hello is optional
		// (RFC 2661 s5.5), so how long that takes is the peer's business and may be
		// a long time; every session in the tunnel stays up meanwhile.
		//
		// RFC 2661 s3.3: StopCCN implicitly terminates every session in the tunnel,
		// so the sessions are torn down locally afterwards rather than each sending
		// its own CDN.
		payload := BuildStopCCN(t.localTunnelID, 1, 0, "LAC shutting down")
		if err := t.sendControl(t.remoteTunnelID, 0, payload); err != nil {
			t.logger.Debug("could not send StopCCN",
				zap.Uint16("tunnelID", t.localTunnelID), zap.Error(err))
		}
		close(t.closed)
		t.conn.Close()
		t.closeAllSessions()
		if t.onClose != nil {
			t.onClose()
		}
	})
}

// Alive returns true if the tunnel has not been closed.
func (t *Tunnel) Alive() bool {
	select {
	case <-t.closed:
		return false
	default:
		return true
	}
}

func (t *Tunnel) closeAllSessions() {
	t.mu.Lock()
	sessions := make([]*Session, 0, len(t.sessions))
	for _, s := range t.sessions {
		sessions = append(sessions, s)
	}
	t.mu.Unlock()
	for _, s := range sessions {
		s.closeDueToTunnel()
	}
}

// buildControl allocates the next Ns and returns the serialised control packet
// together with that Ns. The caller that waits for the acknowledgement must use
// the returned value: the counter moves again as soon as any other goroutine
// builds a message, so it cannot be read back afterwards.
func (t *Tunnel) buildControl(tunnelID, sessionID uint16, payload []byte) ([]byte, uint16) {
	ns := uint16(t.ns.Add(1) - 1)
	nr := uint16(t.nr.Load())
	hdr := EncodeControlHeader(tunnelID, sessionID, ns, nr, len(payload))
	return append(hdr, payload...), ns
}

// resendControl retransmits a previously built control packet with an updated Nr.
func (t *Tunnel) resendControl(pkt []byte) error {
	if len(pkt) >= 12 {
		nr := uint16(t.nr.Load())
		binary.BigEndian.PutUint16(pkt[10:12], nr)
	}
	return t.writePacket(pkt)
}

// sendControl allocates the next Ns and writes the message while holding the
// write lock, so the sequence numbers reach the wire in the order they were
// issued. Allocating first and locking afterwards let a second sender take Ns+1
// and win the lock ahead of the holder of Ns, which the peer sees as a gap.
func (t *Tunnel) sendControl(tunnelID, sessionID uint16, payload []byte) error {
	_, _, err := t.sendFirstControl(tunnelID, sessionID, payload)
	return err
}

// sendFirstControl is sendControl for a message that is retransmitted until the
// peer answers: it returns the packet for resendControl and the Ns to wait on.
// Several calls are set up on one tunnel at the same time, and their first
// transmissions must leave in Ns order for the reason sendControl gives.
//
// A message that the socket refuses was never on the wire, so its Ns is given
// back and the next message takes it: the sequence that the peer sees has no
// gap. The Ns is given back with the write lock held. Every message after the
// SCCRQ takes its Ns here, with that lock held, and the SCCRQ takes the first
// Ns before the tunnel has a second goroutine, so no other message can take an
// Ns between the allocation and the return. The Ns is counted before the
// write, so that updatePeerNr does not refuse an acknowledgement that arrives
// while the write returns.
func (t *Tunnel) sendFirstControl(tunnelID, sessionID uint16, payload []byte) ([]byte, uint16, error) {
	select {
	case <-t.closed:
		return nil, 0, errTunnelClosed
	default:
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	pkt, ns := t.buildControl(tunnelID, sessionID, payload)
	if _, err := t.conn.Write(pkt); err != nil {
		t.ns.Add(^uint32(0))
		return nil, 0, err
	}
	return pkt, ns, nil
}

// sendZLB sends a Zero-Length Body acknowledgment.
func (t *Tunnel) sendZLB() {
	nr := uint16(t.nr.Load())
	ns := uint16(t.ns.Load())
	hdr := EncodeControlHeader(t.remoteTunnelID, 0, ns, nr, 0)
	_ = t.writePacket(hdr)
}

// updatePeerNr advances the tracked peer Nr and signals any waiters.
//
// An Nr is the Ns that the peer expects next (RFC 2661 s5.8), so a true one is
// never past the next Ns that this tunnel will send. An Nr that is past it
// acknowledges a message that was not sent, and it is ignored: if it were
// stored, it would stand as the acknowledgement of every later message. The
// comparison is the one that s5.8 defines for sequence numbers, modulo 65536,
// so it holds across the wrap of the counter.
func (t *Tunnel) updatePeerNr(nr uint16) {
	if int16(nr-uint16(t.ns.Load())) > 0 {
		return
	}
	t.peerNrMu.Lock()
	defer t.peerNrMu.Unlock()
	if nr != t.peerNr && int16(nr-t.peerNr) > 0 {
		t.peerNr = nr
		close(t.peerNrCh)
		t.peerNrCh = make(chan struct{})
	}
}

// peerAcked reports whether the peer's Nr has moved past sentNs, which is the
// only evidence that the peer received that message.
func (t *Tunnel) peerAcked(sentNs uint16) bool {
	t.peerNrMu.Lock()
	defer t.peerNrMu.Unlock()
	return int16(t.peerNr-(sentNs+1)) >= 0
}

// currentPeerNr returns the last Nr that the peer sent. A caller compares two
// readings to learn whether the peer acknowledged anything in between.
func (t *Tunnel) currentPeerNr() uint16 {
	t.peerNrMu.Lock()
	defer t.peerNrMu.Unlock()
	return t.peerNr
}

// clearUnacknowledged applies RFC 2661 s5.8: a control message that the peer
// never acknowledged through the whole retransmission schedule means the
// control connection is lost, so the tunnel and every session in it are
// cleared. Data and ZLB packets that still arrive do not count, because a
// control connection with a gap in its sequence numbers carries no new call
// however much traffic its old sessions move. retries is the retransmission
// count of the schedule that ended. The returned error wraps errTunnelClosed.
//
// The callers call it only when the peer's Nr stood still for the whole
// schedule; a peer whose Nr moved has a control connection that works. A call
// calls it only for an ICRQ or an ICCN that is also the first message the peer
// has not acknowledged, see controlConnectionLost.
//
// A running tunnel sends every message that has an Ns again until the peer
// acknowledges it or the tunnel closes: an ICRQ and an ICCN by their call and,
// when the call gives up, by withdrawICRQ and withdrawICCN; a HELLO and a CDN
// by retransmitUntilAcked. A retransmission that the socket refuses counts as
// one that was lost, and a message whose first transmission the socket refuses
// has no Ns (see sendFirstControl). The StopCCN is the last message and ends
// the tunnel, and the CDN of the last session of a tunnel is followed at once
// by that StopCCN. So the sequence has no gap, and a clear never follows from
// one datagram that was lost or refused.
//
// The peer gets one StopCCN, best effort, so that an LNS which still receives
// from this LAC releases the calls at once. The line in the log is written by
// the one call that closes the tunnel.
func (t *Tunnel) clearUnacknowledged(message string, retries int) error {
	sessions := t.SessionCount()
	if t.die(true) {
		t.logger.Warn("control connection lost: the LNS acknowledged no "+message+
			" through every retransmission, the tunnel and its sessions are cleared",
			zap.Uint16("tunnelID", t.localTunnelID),
			zap.String("lns", t.conn.RemoteAddr().String()),
			zap.Int("retransmissions", retries),
			zap.Int("sessionCount", sessions))
	}
	return fmt.Errorf("%w: control connection lost, the LNS acknowledged no %s after %d retransmissions",
		errTunnelClosed, message, retries)
}

// controlConnectionLost reports whether an ICRQ or an ICCN that ended the
// schedule of its call unacknowledged proves that the control connection is
// lost (RFC 2661 s5.8). startNr is the peer's Nr before the first transmission
// of the message, and ns is the Ns of the message.
//
// It proves that only when both are true: the peer's Nr stood still through the
// schedule, and the message is the first one that the peer has not
// acknowledged. A peer takes control messages in sequence, so it cannot
// acknowledge a message before the ones that were sent before it. While one of
// those is unacknowledged, the silence of the peer about this message says
// nothing: the earlier message is sent again at intervals of up to ctrlCap, on
// a schedule that can be longer than the one of a call, and the goroutine that
// sends it decides at the end of that schedule whether the tunnel is cleared.
//
// When the result is false, why is the condition that does not hold, in words
// for the error of the call.
func (t *Tunnel) controlConnectionLost(startNr, ns uint16) (lost bool, why string) {
	nr := t.currentPeerNr()
	switch {
	case nr != startNr:
		return false, "acknowledged other messages in that time"
	case nr != ns:
		return false, "has not acknowledged a message that was sent before it"
	default:
		return true, ""
	}
}

// retransmitUntilAcked gives reliable delivery (RFC 2661 s5.8) to a message
// that no subscriber waits for: a HELLO, a CDN, and the ICRQ or ICCN of a call
// that gave up. pkt and ns come from sendFirstControl. The message is sent
// again on the control schedule, with keepRetries as its count, until the peer
// acknowledges its Ns. When a schedule ends and the peer's Nr stood still
// through it, the control connection is lost and the tunnel is cleared; when
// the Nr moved, the control connection works and a new schedule starts. A
// retransmission that the socket refuses counts as one that was lost, and the
// end of the schedule decides. It returns at once with errTunnelClosed when
// the tunnel closes, and nil when the message is acknowledged; every error it
// returns wraps errTunnelClosed.
func (t *Tunnel) retransmitUntilAcked(message string, pkt []byte, ns uint16) error {
	startNr := t.currentPeerNr()
	timeout := t.ctrlBase
	attempt := 0
	for {
		err := t.waitForPeerAck(ns, timeout)
		if !errors.Is(err, errControlTimeout) {
			return err
		}
		if attempt >= t.keepRetries {
			nr := t.currentPeerNr()
			if nr == startNr {
				return t.clearUnacknowledged(message, t.keepRetries)
			}
			startNr, timeout, attempt = nr, t.ctrlBase, 0
		} else {
			attempt++
			timeout = min(timeout*2, t.ctrlCap)
		}
		if err := t.resendControl(pkt); err != nil {
			if errors.Is(err, errTunnelClosed) {
				return err
			}
			t.logger.Debug("the socket refused a retransmission of the "+message,
				zap.Uint16("tunnelID", t.localTunnelID), zap.Error(err))
		}
	}
}

// withdrawICRQ runs in a goroutine of its own for a call that gave up while
// the LNS had not acknowledged its ICRQ and the control connection was not
// proved lost (see controlConnectionLost). The caller has its time-out; the
// ICRQ keeps its Ns, and an LNS delivers control messages in sequence (RFC 2661
// s5.8), so no later message of the tunnel is delivered before it. The ICRQ is
// therefore sent again until the LNS acknowledges it. The LNS then has a call
// that the LAC gave up, and a CDN clears it.
//
// answers is the control channel of the call, which stays registered for the
// local session ID until the goroutine ends: an LNS answers an ICRQ that it
// takes, and the answer says how the call is cleared, see
// answerToWithdrawnICRQ.
//
// The goroutine ends when the CDN is acknowledged and when the tunnel closes,
// which includes the clear that retransmitUntilAcked makes when the LNS
// acknowledges nothing through one full schedule. There is one such goroutine
// for each call that gave up in this way. It holds an Ns that the peer has not
// acknowledged, or it waits one ctrlBase for the answer of the LNS, or it waits
// for the socket to take its CDN. No fixed number limits them: a call spends
// its own whole schedule before it gives up, and an LNS that goes on
// acknowledging the messages of the tunnel ends each of them in turn.
func (t *Tunnel) withdrawICRQ(icrq []byte, ns, localSID uint16, answers chan controlMsg) {
	defer t.unregisterPendingCtrl(localSID, answers)
	if t.retransmitUntilAcked("ICRQ", icrq, ns) != nil {
		return
	}
	headerSID, held := t.answerToWithdrawnICRQ(answers)
	if !held {
		return
	}
	cdn, cdnNs, err := t.sendFirstControlUntilTaken("CDN", headerSID, BuildCDN(localSID, 2, 0, callGivenUpText))
	if err != nil {
		return
	}
	_ = t.retransmitUntilAcked("CDN", cdn, cdnNs)
}

// answerToWithdrawnICRQ reads what the LNS answered to an ICRQ that it
// acknowledged after the call gave up. held reports whether the LNS still
// holds the call, and headerSID is then the Session ID for the header of the
// CDN that clears it (RFC 2661 s4.4.4).
//
//   - An ICRP carries the session ID that the LNS assigned. From then on that
//     value must be in the header of every message of the session, so it is
//     the header Session ID of the CDN.
//   - A CDN means that the LNS refused or cleared the call itself. It holds no
//     call, and held is false. held is also false when the tunnel closes.
//   - With no answer, or an ICRP in which no Assigned Session ID can be read,
//     the LAC has received no session ID from the LNS. RFC 2661 s4.4.4 gives
//     the header Session ID 0 to a message that is sent in that state, and the
//     Assigned Session ID AVP of the CDN names the call.
//
// The receive loop stores the Nr of a message before it routes its body, so an
// answer that came with the acknowledgement can be some instants behind it. An
// LNS can also acknowledge first and answer later. The wait is therefore one
// ctrlBase, the time after which this LAC itself sends a message again.
func (t *Tunnel) answerToWithdrawnICRQ(answers chan controlMsg) (headerSID uint16, held bool) {
	avps, msgType, err := t.waitForControl(answers, t.ctrlBase)
	if errors.Is(err, errTunnelClosed) {
		return 0, false
	}
	if err != nil {
		return 0, true
	}
	if msgType == MsgTypeCDN {
		return 0, false
	}
	if msgType != MsgTypeICRP {
		return 0, true
	}
	sidAVP := FindAVP(avps, 0, AVPAssignedSessionID)
	if sidAVP == nil {
		return 0, true
	}
	remoteSID, err := AVPUint16(sidAVP)
	if err != nil {
		return 0, true
	}
	return remoteSID, true
}

// withdrawICCN is withdrawICRQ for a call that gave up on its ICCN. The LNS
// answered the ICRQ, so it holds the call whether or not the ICCN arrives: the
// CDN leaves at once, after the ICCN in Ns order, and is addressed to the
// session ID that the LNS assigned. The ICCN and then the CDN are sent again
// until each is acknowledged. A CDN that the socket refused at that first
// write has no Ns; it is written when the ICCN is acknowledged, see
// sendFirstControlUntilTaken, because the acknowledged ICCN completes the call
// at the LNS. The goroutine ends as withdrawICRQ says. It holds an Ns that the
// peer has not acknowledged, or it waits for the socket to take its CDN, and
// no fixed number limits these goroutines either.
func (t *Tunnel) withdrawICCN(iccn []byte, ns, localSID, remoteSID uint16) {
	payload := BuildCDN(localSID, 2, 0, callGivenUpText)
	cdn, cdnNs, cdnErr := t.sendFirstControl(t.remoteTunnelID, remoteSID, payload)
	if t.retransmitUntilAcked("ICCN", iccn, ns) != nil {
		return
	}
	if cdnErr != nil {
		cdn, cdnNs, cdnErr = t.sendFirstControlUntilTaken("CDN", remoteSID, payload)
		if cdnErr != nil {
			return
		}
	}
	_ = t.retransmitUntilAcked("CDN", cdn, cdnNs)
}

// sendFirstControlUntilTaken is sendFirstControl for a message that must not
// be given up while the tunnel is up: the CDN of a call that the LAC gave up
// and that the LNS holds. A first write that the socket refuses leaves the
// message with no Ns, so nothing sends it again by itself. The write is
// therefore tried again at the intervals of the control schedule, from
// ctrlBase up to ctrlCap, until the socket takes it. No count ends the tries,
// because a refused write is no evidence about the peer; the tunnel that
// closes ends them, and the only error returned is errTunnelClosed.
func (t *Tunnel) sendFirstControlUntilTaken(message string, sessionID uint16, payload []byte) ([]byte, uint16, error) {
	wait := t.ctrlBase
	for {
		pkt, ns, err := t.sendFirstControl(t.remoteTunnelID, sessionID, payload)
		if err == nil {
			return pkt, ns, nil
		}
		if errors.Is(err, errTunnelClosed) {
			return nil, 0, errTunnelClosed
		}
		t.logger.Debug("the socket refused the first transmission of the "+message+", trying again",
			zap.Uint16("tunnelID", t.localTunnelID), zap.Error(err))
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-t.closed:
			timer.Stop()
			return nil, 0, errTunnelClosed
		}
		wait = min(wait*2, t.ctrlCap)
	}
}

// waitForPeerAck waits for recvLoop to observe the peer advancing Nr past sentNs.
// Used after recvLoop has started: for the SCCCN, for the ICCN of a call, and
// for every message that retransmitUntilAcked delivers.
func (t *Tunnel) waitForPeerAck(sentNs uint16, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		t.peerNrMu.Lock()
		if int16(t.peerNr-(sentNs+1)) >= 0 {
			t.peerNrMu.Unlock()
			return nil
		}
		ch := t.peerNrCh
		t.peerNrMu.Unlock()

		select {
		case <-ch:
		case <-deadline.C:
			return errControlTimeout
		case <-t.closed:
			return errTunnelClosed
		}
	}
}

func (t *Tunnel) writePacket(pkt []byte) error {
	select {
	case <-t.closed:
		return errTunnelClosed
	default:
	}
	t.writeMu.Lock()
	_, err := t.conn.Write(pkt)
	t.writeMu.Unlock()
	return err
}

// SendData sends one PPP frame for a session.
//
// The frame is written exactly as given. RFC 2661 s4.1 makes the information
// field of a data message the PPP frame with its HDLC framing removed, which is
// precisely what the caller already holds -- so there is nothing to add and
// nothing to take away.
func (t *Tunnel) SendData(sessionID uint16, frame []byte) error {
	hdr := EncodeDataHeader(t.remoteTunnelID, sessionID)
	pkt := make([]byte, 0, len(hdr)+len(frame))
	pkt = append(pkt, hdr...)
	pkt = append(pkt, frame...)
	return t.writePacket(pkt)
}

// recvControlDirect reads one control message with a deadline.
// Used ONLY during tunnel handshake before recvLoop starts.
//
// A packet whose header names another tunnel ID is dropped and counted, see
// dropForeign. It moves no sequence number and is not acknowledged.
func (t *Tunnel) recvControlDirect(timeout time.Duration) ([]AVP, error) {
	buf := make([]byte, maxPacketSize)
	t.conn.SetReadDeadline(time.Now().Add(timeout))
	defer t.conn.SetReadDeadline(time.Time{})

	for {
		n, err := t.conn.Read(buf)
		if err != nil {
			return nil, err
		}
		hdr, off, err := DecodeHeader(buf[:n])
		if err != nil {
			continue
		}
		if t.dropForeign(hdr) > 0 {
			continue
		}
		if !hdr.IsControl {
			continue
		}
		t.updatePeerNr(hdr.Nr)
		expectedNr := uint16(t.nr.Load())
		if hdr.Ns != expectedNr {
			t.sendZLB()
			continue
		}
		t.nr.Store(uint32(hdr.Ns + 1))
		t.sendZLB()

		if off >= n {
			continue
		}
		avps, err := t.decodeControl(buf[off:n])
		if err != nil {
			return nil, fmt.Errorf("decode AVPs: %w", err)
		}
		return avps, nil
	}
}

// decodeControl returns the AVPs of a received control message.
//
// A message with a hidden AVP is refused whole, as DecodeAVPs refuses it, with
// two exceptions: a CDN and a StopCCN. Those two release what the LNS has
// released already, and the header and the AVPs that are not hidden say which
// call, or that the tunnel, is meant. The message was acknowledged before its
// AVPs were read, so the LNS does not send it again: to refuse it would keep a
// session or a tunnel that the LNS has released. The hidden AVPs of such a
// message are left out and their values are not read, so a hidden Result Code
// is the same as none, and the line in the log says that AVPs were left out.
func (t *Tunnel) decodeControl(payload []byte) ([]AVP, error) {
	avps, err := DecodeAVPs(payload)
	if !errors.Is(err, errHiddenAVP) {
		return avps, err
	}
	visible, visibleErr := parseAVPs(payload, true)
	if visibleErr != nil {
		return nil, visibleErr
	}
	msgType, typeErr := GetMessageType(visible)
	if typeErr != nil || (msgType != MsgTypeCDN && msgType != MsgTypeStopCCN) {
		return nil, err
	}
	t.logger.Warn("hidden AVPs of a control message were left out",
		zap.Uint16("tunnelID", t.localTunnelID),
		zap.Uint16("type", msgType),
		zap.Error(err))
	return visible, nil
}

// registerPendingCtrl creates a buffered channel for receiving control
// responses routed by recvLoop for the given local session ID.
// Must be called before sending the request that triggers the response.
// The channel is given back with unregisterPendingCtrl.
func (t *Tunnel) registerPendingCtrl(sid uint16) chan controlMsg {
	ch := make(chan controlMsg, 1)
	t.pendingCtrlMu.Lock()
	t.pendingCtrls[sid] = ch
	t.pendingCtrlMu.Unlock()
	return ch
}

// unregisterPendingCtrl ends the registration that returned ch. It removes the
// entry of the session ID only while that entry is ch: the channel of a call
// that gave up can stay registered for as long as withdrawICRQ runs, and a
// session ID that came round to a new call in that time has the channel of
// that call under it.
func (t *Tunnel) unregisterPendingCtrl(sid uint16, ch chan controlMsg) {
	t.pendingCtrlMu.Lock()
	if t.pendingCtrls[sid] == ch {
		delete(t.pendingCtrls, sid)
	}
	t.pendingCtrlMu.Unlock()
}

func (t *Tunnel) waitForControl(ch chan controlMsg, timeout time.Duration) ([]AVP, uint16, error) {
	select {
	case msg := <-ch:
		return msg.avps, msg.msgType, nil
	case <-time.After(timeout):
		return nil, 0, errControlTimeout
	case <-t.closed:
		return nil, 0, errTunnelClosed
	}
}

// logForeignDrop reports a packet that the receive loop dropped for its tunnel
// ID: the first one of the tunnel at Warn, because it points at a peer that is
// confused or at a sender that is not the LNS, and the others at Debug.
func (t *Tunnel) logForeignDrop(got uint16, dropped uint64) {
	fields := []zap.Field{
		zap.Uint16("tunnelID", t.localTunnelID),
		zap.Uint16("got", got),
		zap.Uint64("count", dropped),
	}
	if t.foreignWarned.CompareAndSwap(false, true) {
		t.logger.Warn("L2TP packet for a different tunnel ID dropped", fields...)
		return
	}
	if ce := t.logger.Check(zap.DebugLevel, "L2TP packet for a different tunnel ID dropped"); ce != nil {
		ce.Write(fields...)
	}
}

// recvLoop is the main receive loop for the tunnel.
// It demuxes packets to sessions and handles control messages.
//
// A packet whose header names another tunnel ID is dropped before either, see
// dropForeign: it reaches no session and moves no sequence number.
func (t *Tunnel) recvLoop() {
	buf := make([]byte, maxPacketSize)
	for {
		select {
		case <-t.closed:
			return
		default:
		}
		if t.helloInterval > 0 {
			t.conn.SetReadDeadline(time.Now().Add(t.helloInterval * 3))
		}
		n, err := t.conn.Read(buf)
		if err != nil {
			select {
			case <-t.closed:
				return
			default:
			}
			t.logger.Warn("tunnel read error, closing",
				zap.Uint16("tunnelID", t.localTunnelID),
				zap.Error(err))
			t.die(false)
			return
		}
		hdr, off, err := DecodeHeader(buf[:n])
		if err != nil {
			continue
		}
		// DecodeHeader already bounds off, so this never fires today. It stays
		// because everything below slices buf[off:n]: a decoder that ever got
		// this wrong would panic the whole tunnel rather than drop one packet.
		if off > n {
			continue
		}
		if dropped := t.dropForeign(hdr); dropped > 0 {
			t.logForeignDrop(hdr.Tunnel, dropped)
			continue
		}

		if hdr.IsControl {
			t.handleControl(hdr, buf[off:n])
		} else {
			t.handleData(hdr, buf[off:n])
		}
	}
}

// handleControl takes one control message from the receive loop.
//
// The Nr of every control message is read, whatever its Ns: RFC 2661 s5.8
// holds a sent message until a control message arrives whose Nr shows its
// receipt, and lets the peer put that acknowledgement on any message, a
// duplicate that it sends again included. Only the body of a message whose Ns
// is not the expected one is left out.
func (t *Tunnel) handleControl(hdr Header, payload []byte) {
	t.updatePeerNr(hdr.Nr)
	if len(payload) == 0 {
		return // ZLB ack
	}

	expectedNr := uint16(t.nr.Load())
	if hdr.Ns != expectedNr {
		t.sendZLB()
		return
	}
	t.nr.Store(uint32(hdr.Ns + 1))
	t.sendZLB()

	avps, err := t.decodeControl(payload)
	if err != nil {
		t.logger.Warn("failed to decode control AVPs",
			zap.Uint16("tunnelID", t.localTunnelID), zap.Error(err))
		return
	}
	msgType, err := GetMessageType(avps)
	if err != nil {
		t.logger.Debug("failed to get message type", zap.Error(err))
		return
	}

	if hdr.Session != 0 {
		t.mu.RLock()
		s := t.sessions[hdr.Session]
		t.mu.RUnlock()
		if s != nil {
			s.noteInboundControl(msgType, avps)
		}
	}

	// Route ICRP/CDN to the session that is waiting for it, keyed by
	// the header Session field (which is our local session ID per RFC 2661).
	if msgType == MsgTypeICRP || msgType == MsgTypeCDN {
		t.pendingCtrlMu.Lock()
		ch := t.pendingCtrls[hdr.Session]
		t.pendingCtrlMu.Unlock()
		if ch != nil {
			select {
			case ch <- controlMsg{avps: avps, msgType: msgType}:
				if msgType == MsgTypeICRP {
					return
				}
			default:
			}
		}
	}

	switch msgType {
	case MsgTypeStopCCN:
		logFields := []zap.Field{zap.Uint16("tunnelID", t.localTunnelID)}
		if rcAVP := FindAVP(avps, 0, AVPResultCode); rcAVP != nil && len(rcAVP.Value) >= 2 {
			resultCode := binary.BigEndian.Uint16(rcAVP.Value[0:2])
			logFields = append(logFields, zap.Uint16("resultCode", resultCode))
			if len(rcAVP.Value) >= 4 {
				errorCode := binary.BigEndian.Uint16(rcAVP.Value[2:4])
				logFields = append(logFields, zap.Uint16("errorCode", errorCode))
			}
			if len(rcAVP.Value) > 4 {
				logFields = append(logFields, zap.String("errorMsg", sanitiseResultMessage(rcAVP.Value[4:])))
			}
		}
		t.logger.Warn("received StopCCN from LNS", logFields...)
		// StopCCN implicitly terminates every session (RFC 2661 s3.3), so give
		// each one the reason before they are closed -- otherwise a session torn
		// down this way reports CloseReason() == (0,0,"") and the LAC has nothing
		// to tell its client.
		result, errCode, msg := parseResultCode(avps)
		t.mu.RLock()
		victims := make([]*Session, 0, len(t.sessions))
		for _, sess := range t.sessions {
			victims = append(victims, sess)
		}
		t.mu.RUnlock()
		for _, sess := range victims {
			sess.noteCloseReason(result, errCode, msg)
		}
		t.die(false)
	case MsgTypeHello:
		// Hello is just acknowledged (ZLB already sent above)
	case MsgTypeCDN:
		t.handleCDN(hdr, avps)
	default:
		t.logger.Debug("unhandled control message",
			zap.Uint16("type", msgType),
			zap.Uint16("tunnelID", t.localTunnelID))
	}
}

func (t *Tunnel) handleCDN(hdr Header, avps []AVP) {
	// The Result Code says why. Keep it: it is the only thing that lets the LAC
	// tell its client whether this was worth retrying (RFC 2661 s4.4.2).
	result, errCode, msg := parseResultCode(avps)

	// RFC 2661 s3.1 makes the header's Session field the authoritative identifier
	// of the local session, and it is this map's key -- so the common path needs
	// no read of a session's own fields. The Assigned Session ID AVP is a fallback
	// for peers that leave the header zero.
	var target *Session
	t.mu.RLock()
	if hdr.Session != 0 {
		target = t.sessions[hdr.Session]
	}
	if target == nil {
		if avp := FindAVP(avps, 0, AVPAssignedSessionID); avp != nil {
			if remoteSID, err := AVPUint16(avp); err == nil {
				for _, s := range t.sessions {
					if s.remoteSID() == remoteSID {
						target = s
						break
					}
				}
			}
		}
	}
	t.mu.RUnlock()

	if target == nil {
		t.logger.Debug("CDN for an unknown session",
			zap.Uint16("tunnelID", t.localTunnelID), zap.Uint16("headerSession", hdr.Session))
		return
	}
	target.noteCloseReason(result, errCode, msg)
	target.closeDueToLNS()
}

// maxResultMessage bounds the peer-controlled text that reaches our logs and the
// SessionReason sent to the client. The AVP length field is 10 bits, so a single
// Result Code can carry a kilobyte of anything.
const maxResultMessage = 256

// sanitiseResultMessage makes peer text safe to log and forward: valid UTF-8,
// bounded, and free of control characters that would corrupt a log line.
func sanitiseResultMessage(b []byte) string {
	if len(b) > maxResultMessage {
		b = b[:maxResultMessage]
	}
	out := make([]rune, 0, len(b))
	for _, r := range string(b) {
		if r == utf8.RuneError || unicode.IsControl(r) {
			r = ' '
		}
		out = append(out, r)
	}
	return strings.TrimSpace(string(out))
}

// parseResultCode pulls the Result Code AVP apart: result(2) + error(2) +
// optional message, per RFC 2661 s4.4.2. Missing or short values report zeroes
// rather than failing, since a peer is free to omit them.
func parseResultCode(avps []AVP) (result, errCode uint16, msg string) {
	avp := FindAVP(avps, 0, AVPResultCode)
	if avp == nil {
		return 0, 0, ""
	}
	v := avp.Value
	if len(v) >= 2 {
		result = binary.BigEndian.Uint16(v[0:2])
	}
	if len(v) >= 4 {
		errCode = binary.BigEndian.Uint16(v[2:4])
	}
	if len(v) > 4 {
		msg = sanitiseResultMessage(v[4:])
	}
	return result, errCode, msg
}

// describeResultCode renders a Result Code AVP for an error message, naming the
// StopCCN result codes of RFC 2661 s4.4.2.
//
// The peer's own message is included because the Result Code alone is coarse:
// several quite different configuration mistakes share one code, and the text is
// the only thing that separates them.
func describeResultCode(avps []AVP) string {
	result, errCode, msg := parseResultCode(avps)
	if result == 0 && errCode == 0 && msg == "" {
		return "no Result Code given"
	}
	out := fmt.Sprintf("result=%d", result)
	switch result {
	case 2:
		out += " (general error)"
	case 4:
		out += " (not authorized)"
	case 5:
		out += " (unsupported protocol version)"
	}
	if errCode != 0 {
		out += fmt.Sprintf(" error=%d", errCode)
	}
	if msg != "" {
		out += fmt.Sprintf(" message=%q", msg)
	}
	return out
}

func (t *Tunnel) handleData(hdr Header, payload []byte) {
	if len(payload) == 0 {
		return
	}
	t.mu.RLock()
	s, ok := t.sessions[hdr.Session]
	t.mu.RUnlock()
	if !ok {
		return
	}
	// Verbatim, deliberately.
	//
	// Whether this frame carries a leading FF 03, and whether its protocol field
	// is one octet or two, was settled between the subscriber's pppd and the LNS
	// end to end through this tunnel. The LAC was not part of that negotiation and
	// is never told its result.
	//
	// This used to split the protocol field out and the endpoint glued it back on.
	// That was not wrong -- it wrote back the same octets it had skipped, so a
	// misread of a compressed field cancelled itself out -- but it was a round
	// trip whose result nothing used, resting on an invariant nobody had stated.
	// Not interpreting the frame is shorter and true by construction.
	s.deliverPPP(payload)
}

// helloLoop sends one HELLO in each interval and delivers it reliably, see
// retransmitUntilAcked. A HELLO that is not yet acknowledged when the next
// interval ends takes the place of the next one. A HELLO whose first
// transmission the socket refuses has no Ns and is not sent again: the next
// interval sends the next one. The loop ends when the tunnel closes.
func (t *Tunnel) helloLoop() {
	ticker := time.NewTicker(t.helloInterval)
	defer ticker.Stop()
	for {
		select {
		case <-t.closed:
			return
		case <-ticker.C:
			pkt, ns, err := t.sendFirstControl(t.remoteTunnelID, 0, BuildHello())
			if errors.Is(err, errTunnelClosed) {
				return
			}
			if err != nil {
				t.logger.Debug("the socket refused a HELLO",
					zap.Uint16("tunnelID", t.localTunnelID), zap.Error(err))
				continue
			}
			if err := t.retransmitUntilAcked("HELLO", pkt, ns); err != nil {
				return
			}
		}
	}
}

// die closes a tunnel whose control connection is lost or was stopped by the
// peer, with every session in it, and reports whether this call is the one that
// closed it. With stopCCN it first sends the peer one StopCCN, best effort.
func (t *Tunnel) die(stopCCN bool) (closedHere bool) {
	t.closeOnce.Do(func() {
		closedHere = true
		if stopCCN {
			payload := BuildStopCCN(t.localTunnelID, 1, 0, "control connection lost")
			if err := t.sendControl(t.remoteTunnelID, 0, payload); err != nil {
				t.logger.Debug("could not send StopCCN",
					zap.Uint16("tunnelID", t.localTunnelID), zap.Error(err))
			}
		}
		close(t.closed)
		t.conn.Close()
		count := t.SessionCount()
		t.logger.Warn("tunnel died",
			zap.Uint16("tunnelID", t.localTunnelID),
			zap.Int("sessionCount", count))
		t.closeAllSessions()
		if t.onClose != nil {
			t.onClose()
		}
	})
	return closedHere
}
