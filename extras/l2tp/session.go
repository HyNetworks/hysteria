package l2tp

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/apernet/hysteria/extras/v2/ppplog"
	"go.uber.org/zap"
)

var errSessionClosed = errors.New("l2tp: session closed")

// Who ended a session, in the order the session learns it.
type closeCause uint32

const (
	// closeCauseLocal: we closed it, so there is nothing to report.
	closeCauseLocal closeCause = iota
	// closeCauseLNS: the LNS sent a CDN. This is the only cause that carries a
	// verdict about the subscriber.
	closeCauseLNS
	// closeCauseTunnel: the control connection died underneath us. Says nothing
	// about the credentials.
	closeCauseTunnel
)

// Session represents an L2TP session within a tunnel.
type Session struct {
	tunnel *Tunnel
	logger *zap.Logger

	localSessionID uint16
	// remoteSessionID is written by establish on the creating goroutine while
	// recvLoop may already be scanning the tunnel's session map -- CreateSession
	// registers the session before establishing it -- so it is not a plain field.
	remoteSessionID atomic.Uint32
	callSerial      uint32
	callingNumber   string
	// subscriber identifies whose call this is, for logs. It is the Hysteria2
	// authentication identity, not a PPP username: this LAC never sees one,
	// because the LNS runs authentication itself.
	subscriber string

	// Channel for receiving whole PPP frames from the tunnel's demux loop
	recvCh chan []byte

	closed    chan struct{}
	closeOnce sync.Once
	// cause records who ended the session. Written before closed is closed, so
	// anyone woken by that channel sees it.
	cause atomic.Uint32

	// closeResult/closeError/closeMessage hold the Result Code AVP from the CDN
	// that ended this session, so the LAC can tell its client why rather than
	// reporting a bare disconnect.
	closeMu      sync.Mutex
	closeResult  uint16
	closeError   uint16
	closeMessage string

	established            atomic.Bool
	firstInboundDataLogged atomic.Bool
	firstInboundCtrlLogged atomic.Bool

	// dropped counts inbound frames discarded because recvCh was full. Non-zero
	// means the PPP reader fell behind the LNS.
	dropped atomic.Uint64
}

var callSerialCounter atomic.Uint32

func newSession(t *Tunnel, localSID uint16, subscriber, callingNumber string) *Session {
	return &Session{
		tunnel:         t,
		logger:         t.logger,
		localSessionID: localSID,
		callSerial:     callSerialCounter.Add(1),
		callingNumber:  callingNumber,
		subscriber:     subscriber,
		recvCh:         make(chan []byte, 256),
		closed:         make(chan struct{}),
	}
}

// establish performs the ICRQ -> ICRP -> ICCN handshake.
// The pending-control waiter is registered BEFORE sending ICRQ so that
// a fast LNS reply cannot be lost, and each session has its own channel
// so concurrent session setups on the same tunnel don't interfere.
//
// How it fails tells the caller what is left of the tunnel:
//
//   - A CDN in answer to the ICRQ returns a *CallRefusedError. The LNS is
//     reachable and the tunnel stays.
//   - An ICRQ that the LNS acknowledged and then never answered returns a
//     timeout. The control connection works, so the tunnel stays.
//   - An ICRQ or an ICCN that the LNS never acknowledged clears the tunnel and
//     every session in it (RFC 2661 s5.8, see Tunnel.clearUnacknowledged) when
//     it proves that the control connection is lost: the Nr of the LNS stood
//     still through the whole schedule of that message, and the message is the
//     first one that the LNS has not acknowledged. The error wraps
//     errTunnelClosed.
//   - An ICRQ or an ICCN that the LNS never acknowledged returns a timeout, and
//     the tunnel stays, in the two other cases (see
//     Tunnel.controlConnectionLost). When the Nr moved during that schedule,
//     the LNS acknowledges other messages. When the Nr is before the Ns of the
//     message, a message that was sent earlier is still in retransmission: the
//     LNS takes messages in sequence and cannot acknowledge this one before it,
//     and the sender of the earlier message decides on its own schedule
//     whether the tunnel is cleared. In both cases the message keeps its place
//     in the sequence of the control connection: Tunnel.withdrawICRQ or
//     Tunnel.withdrawICCN goes on sending it until the LNS acknowledges it or
//     the tunnel closes, and clears the call at the LNS with a CDN. An ICRQ
//     takes the control channel of the call with it, so that the answer of the
//     LNS is still read.
//
// The first transmission of the ICRQ or of the ICCN that the socket refuses
// fails the call, and the message has no Ns. A retransmission that the socket
// refuses counts as one that was lost, and the end of the schedule decides.
func (s *Session) establish() error {
	ch := s.tunnel.registerPendingCtrl(s.localSessionID)
	withdrawn := false
	defer func() {
		if !withdrawn {
			s.tunnel.unregisterPendingCtrl(s.localSessionID, ch)
		}
	}()

	s.logger.Debug("sending ICRQ",
		zap.Uint16("localSessionID", s.localSessionID),
		zap.Uint32("callSerial", s.callSerial),
		zap.String("callingNumber", s.callingNumber))

	icrqPayload := BuildICRQ(s.localSessionID, s.callSerial, s.callingNumber)
	icrqStartNr := s.tunnel.currentPeerNr()
	pkt, icrqNs, err := s.tunnel.sendFirstControl(s.tunnel.remoteTunnelID, 0, icrqPayload)
	if err != nil {
		return fmt.Errorf("send ICRQ: %w", err)
	}

	var avps []AVP
	var msgType uint16
	timeout := s.tunnel.ctrlBase
	for attempt := 0; ; attempt++ {
		var err error
		avps, msgType, err = s.tunnel.waitForControl(ch, timeout)
		if err == nil {
			break
		}
		if !errors.Is(err, errControlTimeout) {
			return fmt.Errorf("recv ICRP: %w", err)
		}
		if attempt >= s.tunnel.ctrlRetries {
			if s.tunnel.peerAcked(icrqNs) {
				return fmt.Errorf("recv ICRP: %w (the LNS acknowledged the ICRQ and did not answer it, after %d retries)",
					err, s.tunnel.ctrlRetries)
			}
			lost, why := s.tunnel.controlConnectionLost(icrqStartNr, icrqNs)
			if !lost {
				withdrawn = true
				go s.tunnel.withdrawICRQ(pkt, icrqNs, s.localSessionID, ch)
				return fmt.Errorf("recv ICRP: %w (the LNS did not acknowledge the ICRQ after %d retries and %s)",
					err, s.tunnel.ctrlRetries, why)
			}
			return fmt.Errorf("recv ICRP: %w", s.tunnel.clearUnacknowledged("ICRQ", s.tunnel.ctrlRetries))
		}
		timeout = min(timeout*2, s.tunnel.ctrlCap)
		s.logger.Debug("ICRQ timeout, retransmitting", zap.Int("attempt", attempt+1))
		if err := s.tunnel.resendControl(pkt); err != nil {
			if errors.Is(err, errTunnelClosed) {
				return fmt.Errorf("send ICRQ: %w", err)
			}
			s.logger.Debug("the socket refused a retransmission of the ICRQ", zap.Error(err))
		}
	}

	if msgType == MsgTypeCDN {
		result, errCode, msg := parseResultCode(avps)
		return &CallRefusedError{Result: result, Code: errCode, Message: msg}
	}
	// Unreachable while handleControl routes only ICRP and CDN to this channel,
	// and kept so that widening that filter cannot silently turn some other
	// message into an established call.
	if msgType != MsgTypeICRP {
		return fmt.Errorf("expected ICRP, got msg type %d", msgType)
	}

	sidAVP := FindAVP(avps, 0, AVPAssignedSessionID)
	if sidAVP == nil {
		return fmt.Errorf("%w: Assigned Session ID in ICRP", ErrMissingAVP)
	}
	remoteSID, err := AVPUint16(sidAVP)
	if err != nil {
		return err
	}
	s.remoteSessionID.Store(uint32(remoteSID))

	s.logger.Debug("received ICRP",
		zap.Uint16("remoteSessionID", remoteSID))

	iccnPayload := BuildICCN()
	s.logger.Debug("sending ICCN",
		zap.Uint16("remoteSessionID", s.remoteSID()),
		zap.String("subscriber", s.subscriber))
	iccnStartNr := s.tunnel.currentPeerNr()
	iccnPkt, iccnNs, err := s.tunnel.sendFirstControl(s.tunnel.remoteTunnelID, s.remoteSID(), iccnPayload)
	if err != nil {
		return fmt.Errorf("send ICCN: %w", err)
	}
	{
		ackTimeout := s.tunnel.ctrlBase
		for attempt := 0; ; attempt++ {
			err := s.tunnel.waitForPeerAck(iccnNs, ackTimeout)
			if err == nil {
				break
			}
			if !errors.Is(err, errControlTimeout) {
				return fmt.Errorf("ICCN ack: %w", err)
			}
			if attempt >= s.tunnel.ctrlRetries {
				lost, why := s.tunnel.controlConnectionLost(iccnStartNr, iccnNs)
				if !lost {
					go s.tunnel.withdrawICCN(iccnPkt, iccnNs, s.localSessionID, s.remoteSID())
					return fmt.Errorf("ICCN ack: %w (the LNS did not acknowledge the ICCN after %d retries and %s)",
						err, s.tunnel.ctrlRetries, why)
				}
				return fmt.Errorf("ICCN ack: %w", s.tunnel.clearUnacknowledged("ICCN", s.tunnel.ctrlRetries))
			}
			ackTimeout = min(ackTimeout*2, s.tunnel.ctrlCap)
			s.logger.Debug("ICCN ack timeout, retransmitting", zap.Int("attempt", attempt+1))
			if err := s.tunnel.resendControl(iccnPkt); err != nil {
				if errors.Is(err, errTunnelClosed) {
					return fmt.Errorf("send ICCN: %w", err)
				}
				s.logger.Debug("the socket refused a retransmission of the ICCN", zap.Error(err))
			}
		}
	}

	s.logger.Debug("session handshake complete",
		zap.Uint16("localSessionID", s.localSessionID),
		zap.Uint16("remoteSessionID", s.remoteSID()))
	s.established.Store(true)
	return nil
}

// SendPPP sends one PPP frame to the LNS, exactly as given.
//
// The frame is opaque here. What is inside it -- which protocol, whether the
// address and control octets are present, whether the protocol field was
// compressed -- is between the subscriber and the LNS, and this session carries
// their conversation without joining it.
func (s *Session) SendPPP(frame []byte) error {
	select {
	case <-s.closed:
		return errSessionClosed
	default:
	}
	return s.tunnel.SendData(s.remoteSID(), frame)
}

// RecvPPP receives one PPP frame from the LNS, exactly as it arrived.
func (s *Session) RecvPPP() ([]byte, error) {
	// recvCh is never closed -- s.closed is the end-of-session signal, and the
	// demux loop keeps the queue alive so a frame in flight has somewhere to go.
	// With both ready, which one wins is arbitrary, so a reader draining a closed
	// session gets the frames that did arrive before it sees the error.
	select {
	case <-s.closed:
		return nil, errSessionClosed
	case frame := <-s.recvCh:
		return frame, nil
	}
}

// deliverPPP is called by the tunnel's demux loop to deliver a PPP frame.
// remoteSID is the session ID the LNS assigned, or 0 before ICRP.
func (s *Session) remoteSID() uint16 { return uint16(s.remoteSessionID.Load()) }

func (s *Session) deliverPPP(payload []byte) {
	if s.established.Load() && s.firstInboundDataLogged.CompareAndSwap(false, true) {
		s.logger.Debug("first inbound PPP data after ICCN",
			append([]zap.Field{zap.Uint16("sessionID", s.localSessionID)}, ppplog.FrameFields(payload)...)...)
	}
	frame := make([]byte, len(payload))
	copy(frame, payload)
	select {
	case s.recvCh <- frame:
	case <-s.closed:
	default:
		// The queue belongs to this session but the goroutine does not: this runs
		// on the tunnel's single demux loop, which also carries every other
		// session's frames and all of the control traffic. Waiting for one stalled
		// subscriber here would stop ICRP, CDN and HELLO for the whole tunnel, so
		// a session whose reader has fallen behind takes every other session on
		// that LNS down with it.
		//
		// Dropping is what the link does anyway. PPP runs over lossy media by
		// design and the upper layers retransmit; 256 frames of slack is already
		// far more than a link that is keeping up ever needs.
		n := s.dropped.Add(1)
		if n == 1 {
			s.logger.Warn("L2TP session queue full, dropping frames; the PPP reader is not keeping up",
				zap.Uint16("sessionID", s.localSessionID))
		} else if ce := s.logger.Check(zap.DebugLevel, "L2TP session frame dropped"); ce != nil {
			ce.Write(zap.Uint16("sessionID", s.localSessionID), zap.Uint64("count", n))
		}
	}
}

// Dropped reports how many inbound frames were discarded because the session's
// reader could not keep up.
func (s *Session) Dropped() uint64 { return s.dropped.Load() }

func (s *Session) noteInboundControl(msgType uint16, avps []AVP) {
	if !s.established.Load() || !s.firstInboundCtrlLogged.CompareAndSwap(false, true) {
		return
	}
	s.logger.Debug("first inbound control after ICCN",
		zap.Uint16("sessionID", s.localSessionID),
		zap.Uint16("msgType", msgType),
		zap.String("avps", summarizeAVPs(avps)))
}

func summarizeAVPs(avps []AVP) string {
	parts := make([]string, 0, len(avps))
	for _, avp := range avps {
		parts = append(parts, fmt.Sprintf("type=%d,len=%d,m=%t", avp.Type, len(avp.Value), avp.Mandatory))
	}
	return strings.Join(parts, "; ")
}

// Close sends CDN and cleans up the session.
//
// The CDN leaves before Close returns and is then delivered reliably by a
// goroutine of its own (see Tunnel.retransmitUntilAcked), so Close never waits
// for the LNS. That goroutine ends at once when the tunnel closes, which is
// what happens when this session is the last one of its tunnel.
func (s *Session) Close() {
	last := false
	s.closeOnce.Do(func() {
		s.cause.Store(uint32(closeCauseLocal))
		close(s.closed)
		cdnPayload := BuildCDN(s.localSessionID, 2, 0, "LAC disconnect")
		cdnPkt, cdnNs, err := s.tunnel.sendFirstControl(s.tunnel.remoteTunnelID, s.remoteSID(), cdnPayload)
		if err == nil {
			go func() { _ = s.tunnel.retransmitUntilAcked("CDN", cdnPkt, cdnNs) }()
		}
		remaining := s.tunnel.removeSession(s.localSessionID)
		s.logger.Info("session closed",
			zap.Uint16("tunnelID", s.tunnel.localTunnelID),
			zap.Uint16("sessionID", s.localSessionID),
			zap.String("subscriber", s.subscriber))
		last = remaining == 0
	})
	// Tearing the tunnel down happens outside the Once, and it has to:
	// Tunnel.Close closes every session it still holds, so a Tunnel.Close racing
	// this one would sit inside the tunnel's Once waiting on this session's Once
	// while this goroutine waited on the tunnel's. Both are reachable at once --
	// TunnelManager.Close during a server shutdown is the other side. Releasing
	// this session's Once first means one of them simply waits for the other.
	if last {
		s.logger.Info("last session ended, closing tunnel",
			zap.Uint16("tunnelID", s.tunnel.localTunnelID))
		s.tunnel.Close()
	}
}

// closeDueToTunnel is called when the tunnel dies.
func (s *Session) closeDueToTunnel() {
	s.closeOnce.Do(func() {
		s.cause.Store(uint32(closeCauseTunnel))
		close(s.closed)
		s.tunnel.removeSession(s.localSessionID)
		s.logger.Warn("session died due to tunnel death",
			zap.Uint16("tunnelID", s.tunnel.localTunnelID),
			zap.Uint16("sessionID", s.localSessionID),
			zap.String("subscriber", s.subscriber))
	})
}

// closeDueToLNS is called when the LNS sends CDN.
// noteCloseReason records the Result Code the LNS sent with its CDN.
func (s *Session) noteCloseReason(result, errCode uint16, msg string) {
	s.closeMu.Lock()
	s.closeResult, s.closeError, s.closeMessage = result, errCode, msg
	s.closeMu.Unlock()
}

// CloseReason returns the Result Code, Error Code and message from the CDN that
// ended this session. A zero result means it was not the LNS that ended it.
func (s *Session) CloseReason() (result, errCode uint16, msg string) {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	return s.closeResult, s.closeError, s.closeMessage
}

func (s *Session) closeDueToLNS() {
	s.closeOnce.Do(func() {
		s.cause.Store(uint32(closeCauseLNS))
		close(s.closed)
		s.tunnel.removeSession(s.localSessionID)
		s.logger.Warn("session CDN received from LNS",
			zap.Uint16("tunnelID", s.tunnel.localTunnelID),
			zap.Uint16("sessionID", s.localSessionID),
			zap.String("subscriber", s.subscriber))
	})
}

// EndedByLNS reports whether the LNS disconnected this session with a CDN, as
// opposed to the tunnel dying underneath it or the LAC closing it. It is the
// difference between "the far end hung up on you" and "the path to the far end
// broke", which is all the LAC can honestly tell its client now that the LNS
// owns authentication.
func (s *Session) EndedByLNS() bool {
	return closeCause(s.cause.Load()) == closeCauseLNS
}
