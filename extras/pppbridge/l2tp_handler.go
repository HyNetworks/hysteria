package pppbridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/ppp"
	"github.com/apernet/hysteria/extras/v2/l2tp"

	"go.uber.org/zap"
)

// L2TPPPPHandler implements server.PPPRequestHandler for L2TP mode.
//
// The LAC is a data-plane bridge and nothing more. It picks an LNS from the
// subscriber's Hysteria2 identity, opens an L2TP session, and relays PPP frames
// verbatim in both directions. It never runs LCP, never authenticates anybody,
// and sends no proxy AVPs -- the LNS negotiates LCP and authentication directly
// with the subscriber's pppd, end to end through the tunnel.
//
// That is a deliberate choice, and RFC 2661 s4.4.5 is explicit that it is a
// supported one: an ICCN without Proxy Authen Type means "this peer cannot
// perform proxy authentication, requiring a restart of the authentication phase
// at the LNS". Most LNS deployments renegotiate regardless of what a LAC
// proxies, so proxying bought little and cost a great deal: a full LCP state
// machine, a CHAP/PAP implementation, verbatim capture of three CONFREQs, and
// the standing problem that the LAC had to tell the subscriber "you are
// authenticated" before the LNS had ruled.
//
// It also means that the LAC sends no subscriber credential in the L2TP control
// connection. That is all it means. PPP authentication runs in the L2TP data
// channel, between the subscriber and the LNS, and that channel is clear text:
// a PAP password and every CHAP exchange are visible to the LAC and to anyone on
// the path from the LAC to the LNS, unless that path is protected outside this
// process. See the package documentation of extras/l2tp.
type L2TPPPPHandler struct {
	TunnelManager *l2tp.TunnelManager
	IDRouter      *l2tp.IDRouter
	LoadBalancer  *l2tp.LoadBalancer
	Logger        *zap.Logger

	// Failover names the groups whose sessions go to the next LNS of the group
	// when the preferred one cannot be reached. A group that is absent or false
	// has one LNS for each subscriber and reports its failure. See
	// placeWithFailover for the rules.
	Failover map[string]bool

	// MTU probe schedule, shared with the relay. Zero selects the defaults.
	ProbeInterval time.Duration
	ProbeGrace    time.Duration
	ProbeFailures int

	// live counts, for each group with failover and each identity that is not
	// empty, the sessions on each LNS: those that are up, and those whose
	// placement has an attempt in progress on that LNS. A new session of an
	// identity goes first to the LNS that has most of them. That is the LNS of
	// the links of its Multilink bundle that are up, unless more sessions of the
	// identity are counted on another LNS. Two placements that read the counts
	// before either has taken one do not see each other, see placeWithFailover.
	// liveMu guards it, and it is never held during network I/O.
	liveMu sync.Mutex
	live   map[liveIdentity]map[liveLNS]int
}

// liveIdentity names the sessions that must stay together: one identity in one
// group. The identity is the value that the sticky choice uses as its key.
type liveIdentity struct {
	group string
	id    string
}

// liveLNS names one LNS the way a tunnel is keyed, by address and secret.
type liveLNS struct {
	address string
	secret  string
}

// trackLive counts one session of an identity on an LNS and returns the
// function that takes the count away again. attemptOn takes the count when a
// placement starts an attempt on the LNS, and releases it when the attempt
// fails. For a session that comes up, HandlePPP defers the release, so the
// count ends with the relay on every path. Nothing is counted for a group
// without failover or for an empty identity, which has no affinity.
func (h *L2TPPPPHandler) trackLive(group, id string, lns l2tp.LNSConfig) (release func()) {
	if !h.Failover[group] || id == "" {
		return func() {}
	}
	who := liveIdentity{group: group, id: id}
	where := liveLNS{address: lns.Address, secret: lns.Secret}
	h.liveMu.Lock()
	if h.live == nil {
		h.live = make(map[liveIdentity]map[liveLNS]int)
	}
	if h.live[who] == nil {
		h.live[who] = make(map[liveLNS]int)
	}
	h.live[who][where]++
	h.liveMu.Unlock()

	return func() {
		h.liveMu.Lock()
		defer h.liveMu.Unlock()
		if h.live[who][where] > 1 {
			h.live[who][where]--
			return
		}
		delete(h.live[who], where)
		if len(h.live[who]) == 0 {
			delete(h.live, who)
		}
	}
}

// placementOrder returns the ranks of the candidates in the order in which a
// new session of the identity tries them, and the rank of the LNS that has
// most of the counted sessions of that identity, see live. That LNS comes
// first, and the candidate order without it follows; of two LNSes with the
// same count the one earlier in the candidate order is taken. When the
// identity has no counted session the result is the candidate order and found
// is false.
func (h *L2TPPPPHandler) placementOrder(group, id string, candidates []l2tp.LNSConfig) (order []int, home int, found bool) {
	most := 0
	h.liveMu.Lock()
	counts := h.live[liveIdentity{group: group, id: id}]
	for rank, lns := range candidates {
		if n := counts[liveLNS{address: lns.Address, secret: lns.Secret}]; n > most {
			home, most, found = rank, n, true
		}
	}
	h.liveMu.Unlock()

	order = make([]int, 0, len(candidates))
	if found {
		order = append(order, home)
	}
	for rank := range candidates {
		if !found || rank != home {
			order = append(order, rank)
		}
	}
	return order, home, found
}

func (h *L2TPPPPHandler) HandlePPP(
	control io.ReadWriteCloser,
	params ppp.SessionParams,
	createDataIO func() (ppp.PPPDataIO, error),
	addr net.Addr,
	id string,
) {
	defer control.Close()
	dataStreams := params.DataStreams
	transportMTU := params.EffectiveMTU(PPPHeaderLen)

	h.Logger.Debug("PPP request received",
		zap.String("addr", addr.String()),
		zap.String("id", id),
		zap.Int("dataStreams", dataStreams),
		zap.Int("transportMTU", transportMTU))

	if err := writePPPResponse(control, true, "OK", dataStreams, transportMTU, responseCaps(params)); err != nil {
		h.Logger.Error("failed to write PPP response", zap.Error(err))
		return
	}

	// The data transport is created before the routing decision so that every
	// path out of here closes it. A refusal that left it open would leave the
	// client's relay pumping into a transport nobody is serving, and the session
	// would hang until the QUIC connection idled out rather than ending with the
	// reason we just wrote.
	dataIO, err := createDataIO()
	if err != nil {
		h.Logger.Error("failed to create data IO", zap.Error(err))
		return
	}
	defer dataIO.Close()

	// Routing needs no PPP at all, because the subscriber is already known: they
	// authenticated to Hysteria2 to get here. A classic LAC has to terminate PPP
	// just to learn who is calling; this one does not.
	group := h.IDRouter.Match(id)
	if group == "" {
		h.Logger.Warn("no LNS group configured for this identity",
			zap.String("addr", addr.String()), zap.String("id", id))
		writeSessionReason(control, SessionReason{
			Code:    ReasonNoRoute,
			Message: "no LNS group is configured for identity " + id,
		})
		return
	}
	session, lnsConfig, release, placed := h.place(control, addr, group, id)
	if !placed {
		return
	}
	defer session.Close()
	defer release()

	// From here the LAC has no opinion about what crosses it. LCP, authentication
	// and NCP all run between the subscriber's pppd and the LNS.
	//
	// The relay runs against a background context on purpose: HandlePPP has no
	// context of its own, and what ends this session is the transport dying or
	// the session closing, both of which the relay already sees.
	// Every other line HandlePPP writes carries addr and id; the relay's did not,
	// so one subscriber's oversize warning was indistinguishable from another's in
	// a server log carrying hundreds of sessions.
	relayLog := h.Logger.With(zap.String("addr", addr.String()), zap.String("id", id))

	// Counted rather than discarded. newRelay allocates its own when passed nil,
	// which made the count unreachable: the relay's warning fires once per session
	// and every drop after it is Debug, so a link losing every full-size packet
	// and a link that lost one look identical.
	var oversize atomic.Uint64

	r := newRelay(dataIO, newL2TPEndpoint(session), relayLog, &oversize)
	r.ProbeInterval, r.ProbeGrace, r.ProbeFailures = h.ProbeInterval, h.ProbeGrace, h.ProbeFailures
	r.PeerReassembles = params.Fragment
	// The LAC does not choose this link's MTU. The subscriber's pppd negotiated it
	// with the LNS end to end, past a bridge that never sees LCP -- so a teardown
	// cannot come back smaller: the rebuilt session negotiates the identical
	// number, and all the round trip achieves is dropping a subscriber whose path
	// was never the problem. Exactly the reasoning MTUFixed carries for nospawn,
	// where pppd is likewise not this process's to configure.
	r.MTUFixed = true
	runErr := r.run(context.Background())

	if dropped := oversize.Load(); dropped > 0 {
		relayLog.Warn("frames were dropped over this session for exceeding the transport limit; "+
			"the MTU the subscriber negotiated with the LNS is larger than this path carries",
			zap.Uint64("count", dropped))
	}

	reason := h.endReason(session)
	writeSessionReason(control, reason)

	h.Logger.Debug("PPP L2TP session ended",
		zap.String("addr", addr.String()), zap.String("id", id),
		zap.String("lns", lnsConfig.Address),
		zap.String("reason", reason.Code.String()), zap.Error(runErr))
}

const (
	// placementLimit is the time within which a session with a fallback may
	// start an attempt on a further LNS. It decides only whether a fallback is
	// started: an attempt in progress is never stopped, so a placement can end
	// later than this.
	//
	// The subscriber's pppd is already sending LCP requests into a bridge that
	// has no LNS behind it yet, and it gives up after ten of them three seconds
	// apart, so the limit is well below 30 s. The first LNS can cost 14 s with
	// the short set-up budget: 7 s for an ICRQ that a tunnel which was already
	// up never acknowledges, and 7 s for the set-up of a new tunnel to the same
	// LNS. The limit is those 14 s, placementReserve, and one second of margin,
	// so that the fallback is still started after that case.
	placementLimit = 23 * time.Second
	// placementReserve is the time that must be left before a fallback is
	// started: one short tunnel set-up to an LNS that does not answer takes 7 s.
	placementReserve = 8 * time.Second
)

// mayTryCandidate reports whether the LNS at this place in the order of a
// placement is still worth an attempt with this much of the placement limit
// left. The first LNS is always tried; a later one is tried only while reserve
// is still left.
func mayTryCandidate(step int, remaining, reserve time.Duration) bool {
	return step == 0 || remaining >= reserve
}

// place selects the LNS for a subscriber and opens the L2TP session on it. When
// no session can be opened it writes the reason to the client and reports
// false. With a session it returns the function that releases the count of
// that session, see trackLive; the caller calls it when the session ends.
//
// The identity is also the Calling Number, which is what an LNS records as the
// Calling-Station-Id. BuildICRQ bounds its length, because with an external
// authenticator this string is not one the LAC chose.
func (h *L2TPPPPHandler) place(control io.Writer, addr net.Addr, group, id string) (*l2tp.Session, l2tp.LNSConfig, func(), bool) {
	if h.Failover[group] {
		return h.placeWithFailover(control, addr, group, id, placementLimit, placementReserve)
	}
	return h.placeOnPreferred(control, addr, group, id)
}

// attemptOn makes one attempt to open a session on an LNS. The session is
// counted on that LNS from the start of the attempt, so that a session of the
// identity whose placement starts after that moment goes first to the same
// LNS. The count is released on every path on which no session comes up, and
// kept for a session that is up: release then takes it away.
func (h *L2TPPPPHandler) attemptOn(group, id string, lns l2tp.LNSConfig, open func() (*l2tp.Session, error)) (*l2tp.Session, func(), error) {
	release := h.trackLive(group, id, lns)
	up := false
	defer func() {
		if !up {
			release()
		}
	}()
	session, err := open()
	if err != nil {
		return nil, nil, err
	}
	up = true
	return session, release, nil
}

// sessionNotEstablishedMessage is what the client is told when its one LNS
// could not take the session.
const sessionNotEstablishedMessage = "the L2TP session could not be established"

// placeOnPreferred is placement for a group without failover: the one LNS that
// the subscriber's identity selects is tried, and its failure is the session's
// failure.
//
// The client is told that the session could not be established and nothing
// more. The address of the LNS is the operator's, and the error text can hold
// what the LNS answered or the state of the tunnel secret; both are in the
// server log.
func (h *L2TPPPPHandler) placeOnPreferred(control io.Writer, addr net.Addr, group, id string) (*l2tp.Session, l2tp.LNSConfig, func(), bool) {
	lnsConfig, ok := h.LoadBalancer.PickSticky(group, id)
	if !ok {
		h.refuseEmptyGroup(control, group, id)
		return nil, l2tp.LNSConfig{}, nil, false
	}

	h.Logger.Debug("LNS selection",
		zap.String("id", id), zap.String("group", group),
		zap.String("selectedLNS", lnsConfig.Address))

	session, err := h.TunnelManager.CreateSession(lnsConfig.Address, lnsConfig.Secret, id, id)
	if err != nil {
		h.Logger.Warn("L2TP session creation failed",
			zap.String("lns", lnsConfig.Address), zap.String("id", id), zap.Error(err))
		writeSessionReason(control, SessionReason{
			Code:    ReasonLNSUnreachable,
			Message: sessionNotEstablishedMessage,
		})
		return nil, l2tp.LNSConfig{}, nil, false
	}

	h.Logger.Info("PPP L2TP session active",
		zap.String("addr", addr.String()), zap.String("id", id),
		zap.String("group", group), zap.String("lns", lnsConfig.Address),
		zap.Int("rank", 0), zap.String("preferredLNS", lnsConfig.Address))
	return session, lnsConfig, func() {}, true
}

// placeWithFailover is placement for a group with failover. The LNSes of the
// group are tried in the order LoadBalancer.Candidates gives for the identity,
// with the LNS of its counted sessions in front when it has any, and the
// session stays on the first one that takes it.
//
//   - An LNS that cannot be reached, or that is held down after a failed tunnel
//     set-up, is passed over and recorded in the trail.
//   - An LNS that refuses the call with a CDN ends the placement. It is
//     reachable and gave a verdict, which goes to the client; a fallback would
//     only hide it.
//   - A further LNS is not started once less than reserve of limit is left.
//     The limit stops no attempt that is in progress.
//   - When every LNS that the placement came to was held down, nothing was
//     sent, and the first LNS of the order gets one real attempt. The tunnel
//     manager runs one set-up for an LNS at a time, so attempts that overlap in
//     time share one SCCRQ exchange. An LNS that refuses the tunnel at once
//     ends each set-up before the next redial arrives, so it gets one exchange
//     for each redial, as it does in a group without failover.
//
// While an identity has sessions in the group, up or with an attempt in
// progress, its new session first tries the LNS that has most of them, and then
// the candidate order without that LNS; a hold-down mark applies to that LNS as
// to any other. A session is counted on an LNS from the moment its placement
// starts an attempt there, see attemptOn. So inside this LAC a new link of a
// Multilink bundle goes first to the LNS of the links that are up, unless more
// sessions of its identity are counted on another LNS, which occurs when
// several of its links are in set-up there at one time. The rule has a second
// limit. The order of a placement is read one time, before its first
// attempt, and no lock is held from that read to the count of the attempt. Two
// placements of one identity that both read the counts before either has
// taken one get the candidate order each, and a placement that follows a
// count does not follow the other link when that link goes on to its next
// candidate. Such links can come up on different LNSes, for example when the
// first candidate is passed over for one of them and its hold-down ends
// before the other one tries it. An empty identity has no such rule.
//
// Nothing here ever moves a session that is up. A session placed on a fallback
// stays there until it ends for a reason of its own, and a new session goes
// back to the preferred LNS when its identity has no counted session elsewhere.
//
// The client is told on how many LNSes an attempt was made and never which: the
// addresses of the group are the operator's, and the full trail is in the
// server log.
func (h *L2TPPPPHandler) placeWithFailover(control io.Writer, addr net.Addr, group, id string, limit, reserve time.Duration) (*l2tp.Session, l2tp.LNSConfig, func(), bool) {
	candidates, ok := h.LoadBalancer.Candidates(group, id)
	if !ok {
		h.refuseEmptyGroup(control, group, id)
		return nil, l2tp.LNSConfig{}, nil, false
	}
	order, home, followsLive := h.placementOrder(group, id, candidates)
	p := &failoverPlacement{
		h: h, control: control, addr: addr, group: group, id: id,
		candidates: candidates, home: home, followsLive: followsLive,
	}

	deadline := time.Now().Add(limit)
	for step, rank := range order {
		if !mayTryCandidate(step, time.Until(deadline), reserve) {
			break
		}
		lnsConfig := candidates[rank]
		h.Logger.Debug("LNS selection",
			zap.String("id", id), zap.String("group", group),
			zap.String("selectedLNS", lnsConfig.Address), zap.Int("rank", rank))

		session, release, err := h.attemptOn(group, id, lnsConfig, func() (*l2tp.Session, error) {
			return h.TunnelManager.CreateSessionOn(lnsConfig, id, id)
		})
		if p.record(rank, err) {
			return p.result(session, lnsConfig, release, err)
		}
	}

	if p.attempts == 0 {
		rank := order[0]
		lnsConfig := candidates[rank]
		h.Logger.Debug("every LNS of the group is held down, trying the first one",
			zap.String("id", id), zap.String("group", group),
			zap.String("selectedLNS", lnsConfig.Address), zap.Int("rank", rank))

		session, release, err := h.attemptOn(group, id, lnsConfig, func() (*l2tp.Session, error) {
			return h.TunnelManager.CreateSession(lnsConfig.Address, lnsConfig.Secret, id, id)
		})
		if p.record(rank, err) {
			return p.result(session, lnsConfig, release, err)
		}
	}

	h.Logger.Warn("no LNS of the group could be reached",
		zap.String("addr", addr.String()), zap.String("id", id),
		zap.String("group", group), zap.String("preferredLNS", candidates[0].Address),
		zap.Int("candidates", len(candidates)), zap.Int("tried", p.attempts),
		zap.Int("heldDown", p.heldDown), zap.Strings("trail", p.trail))
	writeSessionReason(control, reasonGroupUnreachable(group, p.attempts))
	return nil, l2tp.LNSConfig{}, nil, false
}

// failoverPlacement is the state of one placement in a group with failover.
// attempts counts the LNSes on which an attempt was made, heldDown those that
// were passed over with nothing sent, and trail has one line for each failure
// of both kinds. home is the rank of the LNS that had most of the counted
// sessions of the identity when the placement started, and it has a meaning
// only when followsLive is true.
type failoverPlacement struct {
	h           *L2TPPPPHandler
	control     io.Writer
	addr        net.Addr
	group       string
	id          string
	candidates  []l2tp.LNSConfig
	home        int
	followsLive bool

	trail    []string
	attempts int
	heldDown int
}

// record takes the result of one attempt on the candidate of a rank and reports
// whether the placement is over. It is over when the session is up, and when
// the LNS refused the call: record then writes the verdict of the LNS to the
// client. Any other failure goes to the trail and the placement goes on.
//
// A session that is up is reported at Info when it is on the preferred LNS and
// its identity had no counted session on another LNS when the placement
// started. In every other case the line is a warning with the trail: the
// session is on a fallback, or it is on another LNS than the one that had the
// sessions of its identity, up or with an attempt in progress, when the
// placement started; a link there cannot join the Multilink bundle of links
// that are up on another LNS.
func (p *failoverPlacement) record(rank int, err error) (over bool) {
	lns := p.candidates[rank].Address
	if err == nil {
		p.attempts++
		fields := []zap.Field{
			zap.String("addr", p.addr.String()), zap.String("id", p.id),
			zap.String("group", p.group), zap.String("lns", lns),
			zap.Int("rank", rank), zap.String("preferredLNS", p.candidates[0].Address),
		}
		withLive := p.followsLive && rank == p.home
		if rank == 0 && (withLive || !p.followsLive) {
			p.h.Logger.Info("PPP L2TP session active", fields...)
			return true
		}
		fields = append(fields,
			zap.Bool("followsLiveSessions", withLive),
			zap.Strings("trail", p.trail))
		if p.followsLive {
			fields = append(fields, zap.String("liveSessionsLNS", p.candidates[p.home].Address))
		}
		p.h.Logger.Warn("PPP L2TP session active", fields...)
		return true
	}

	var refused *l2tp.CallRefusedError
	if errors.As(err, &refused) {
		p.attempts++
		p.h.Logger.Warn("the LNS refused the call",
			zap.String("addr", p.addr.String()), zap.String("id", p.id),
			zap.String("group", p.group), zap.String("lns", lns),
			zap.Int("rank", rank), zap.Error(err))
		writeSessionReason(p.control, reasonCallRefused(refused.Result, refused.Code, refused.Message))
		return true
	}

	var held *l2tp.HeldDownError
	if errors.As(err, &held) {
		p.heldDown++
	} else {
		p.attempts++
	}
	p.trail = append(p.trail, lns+": "+err.Error())
	return false
}

// result is what placeWithFailover returns for the attempt that ended the
// placement: the session, its LNS and the release of its count, or nothing
// after a refused call.
func (p *failoverPlacement) result(session *l2tp.Session, lns l2tp.LNSConfig, release func(), err error) (*l2tp.Session, l2tp.LNSConfig, func(), bool) {
	if err != nil {
		return nil, l2tp.LNSConfig{}, nil, false
	}
	return session, lns, release, true
}

// refuseEmptyGroup tells the client that its group has no LNS at all.
func (h *L2TPPPPHandler) refuseEmptyGroup(control io.Writer, group, id string) {
	h.Logger.Warn("no LNS available in group",
		zap.String("group", group), zap.String("id", id))
	writeSessionReason(control, SessionReason{
		Code:    ReasonNoLNS,
		Message: "no LNS available in group " + group,
	})
}

// endReason turns however the L2TP session ended into something the client can
// act on.
//
// The LAC no longer knows whether a credential was refused -- that conversation
// is between the subscriber's pppd and the LNS, and pppd sees the CHAP-Failure
// itself. What the LAC can still say is whether the far end hung up and what
// Result Code it gave, which is what distinguishes an LNS that disconnected this
// call from a path that broke.
func (h *L2TPPPPHandler) endReason(session *l2tp.Session) SessionReason {
	res, code, msg := session.CloseReason()
	if res != 0 {
		return reasonFromCDN(res, code, msg)
	}
	if session.EndedByLNS() {
		return SessionReason{Code: ReasonLNSDisconnected, Message: "the LNS disconnected the session"}
	}
	return SessionReason{Code: ReasonLinkDown, Message: "session ended"}
}
