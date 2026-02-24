// Package l2tp is the LAC side of L2TPv2 (RFC 2661): it sets up tunnels to
// LNSes on demand and carries PPP frames on their sessions.
//
// # Security boundary
//
// L2TP gives the path between the LAC and the LNS no protection, and this
// package adds none (RFC 2661 s9.2).
//
//   - Data messages carry each PPP frame in clear text. An observer of the path
//     sees every frame: a PAP password, each CHAP exchange and all user data.
//   - Control messages are clear text also. They carry the host name of the
//     LAC and, as the Calling Number, the identity of each subscriber.
//   - The tunnel secret authenticates the two ends to each other when a tunnel
//     is set up, and does nothing after that (RFC 2661 s9.1). It encrypts
//     nothing and authenticates no later packet, so it is no defence against a
//     party on the path. Because the challenge exchange can be attacked
//     off-line, the secret must be long and random.
//
// Protection of the path is the work of the operating system: IPsec in
// transport mode for the UDP traffic to the LNS (RFC 3193), or a VPN interface
// together with a route or a firewall rule that keeps that traffic on it.
//
// Not implemented: AVP hiding (RFC 2661 s4.3) in either direction, so a control
// message with a hidden AVP is refused; any protection of single packets; and
// sequence numbers on data messages.
//
// What the receive path checks is small and is aimed at a sender that is not on
// the path. The socket is connected, so the system delivers only packets from
// the address and port of the LNS. Each packet must carry the tunnel ID that
// this LAC assigned, a control message must carry the expected sequence number,
// and a data message must name a live session. Tunnel IDs and session IDs start
// from random values. None of this stops a party that can read the path.
package l2tp

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// defaultHoldDown is how long an LNS stays marked unreachable after the set-up
// of a new tunnel to it failed. While the mark stands, CreateSessionOn refuses
// that LNS without sending anything, so a dead LNS that has a reachable
// fallback costs one set-up attempt in each hold-down time and not one for each
// subscriber. CreateSession does not read the mark.
const defaultHoldDown = 60 * time.Second

// TunnelManager manages on-demand L2TP tunnels to LNS endpoints.
// Tunnels are created when first needed and reused by multiple sessions.
// When the last session on a tunnel closes, the tunnel is torn down.
//
// One tunnel is set up for each LNS at a time. A caller that arrives while a
// set-up is in progress waits for its result, so any number of subscribers that
// redial together cause one SCCRQ exchange and get one tunnel.
type TunnelManager struct {
	hostname      string
	helloInterval time.Duration
	logger        *zap.Logger

	// HoldDown, FastSetupRetries, ControlRetryBase and ControlRetryCap let a
	// test run the failure paths in milliseconds. They are not configuration:
	// zero selects the value the protocol constants give (defaultHoldDown,
	// fastSetupRetries, ctrlRetryBaseTimeout, tunnelSetupTimeout). Set them
	// before the first session.
	HoldDown         time.Duration
	FastSetupRetries int
	ControlRetryBase time.Duration
	ControlRetryCap  time.Duration

	mu      sync.Mutex
	closed  bool
	tunnels map[string]*Tunnel // keyed by LNS address and secret
	// dials holds the tunnel set-up in progress for an LNS, if there is one.
	dials map[string]*pendingDial
	// leases counts the callers that took a tunnel for a call and have not
	// finished setting it up. A tunnel with a lease is never closed as idle.
	leases map[*Tunnel]int
	// heldDown holds the LNSes whose last new tunnel could not be set up.
	heldDown map[string]lnsMark
	// fastLNS holds the LNSes that get the short set-up budget.
	fastLNS map[string]struct{}
	nextTID uint16
}

// pendingDial is one tunnel set-up that several callers wait for. t and err are
// written before done is closed and never afterwards. waiters and holdDown are
// guarded by TunnelManager.mu: waiters becomes the tunnel's lease count when
// the set-up succeeds, and holdDown says that a failure marks the LNS: one
// waiter or more has a fallback, or a caller that has one reported the loss of
// the tunnel before this set-up (see markUnreachable).
type pendingDial struct {
	done     chan struct{}
	waiters  int
	holdDown bool
	t        *Tunnel
	err      error
}

// lnsMark records that the set-up of a new tunnel to an LNS failed. since is the
// time of the first failure of the present outage, until is when the LNS may be
// tried again, and err is the text of the failure that set the mark.
type lnsMark struct {
	since time.Time
	until time.Time
	err   string
}

// HeldDownError reports that an LNS was not tried because the set-up of a new
// tunnel to it failed a short time ago. Nothing was sent to the LNS.
type HeldDownError struct {
	LNS   string
	Until time.Time
	Cause string
}

func (e *HeldDownError) Error() string {
	return fmt.Sprintf("LNS %s is held down after a failed tunnel set-up: %s", e.LNS, e.Cause)
}

// NewTunnelManager creates a new tunnel manager.
func NewTunnelManager(hostname string, helloInterval time.Duration, logger *zap.Logger) *TunnelManager {
	return &TunnelManager{
		hostname:      hostname,
		helloInterval: helloInterval,
		logger:        logger,
		tunnels:       make(map[string]*Tunnel),
		dials:         make(map[string]*pendingDial),
		leases:        make(map[*Tunnel]int),
		heldDown:      make(map[string]lnsMark),
		fastLNS:       make(map[string]struct{}),
		nextTID:       randomID(),
	}
}

// SetFastSetup names the LNSes that get the short budget. The messages that
// decide whether a subscriber goes to another LNS (SCCRQ, SCCCN, ICRQ and ICCN)
// are sent again to one of them fastSetupRetries times and not maxCtrlRetries
// times, so that a subscriber can still reach a fallback before its pppd gives
// up. A HELLO and a CDN keep the full count on every LNS: no subscriber waits
// for them, and the tunnel that they would clear carries sessions. The caller
// names an LNS only when its group has a second LNS to go to: on an LNS without
// a fallback the short budget only gives up sooner. The budget belongs to the
// LNS and not to the caller, because callers of several groups share one tunnel
// set-up. Call it before the first session.
func (m *TunnelManager) SetFastSetup(lnses []LNSConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, lns := range lnses {
		m.fastLNS[tunnelCacheKey(lns.Address, lns.Secret)] = struct{}{}
	}
}

// CreateSession establishes (or reuses) a tunnel to the given LNS address
// and creates a new L2TP session with the provided proxy information.
//
// It is the call for a subscriber that has no other LNS to go to, because its
// group has no failover or because every LNS of its group is held down: it
// always tries that LNS, does not read the hold-down mark, and a failure that
// only such callers saw sets none. It joins a set-up in progress, and a tunnel
// that comes up for it ends the hold-down of the LNS. See createSession for
// what it shares with CreateSessionOn.
func (m *TunnelManager) CreateSession(lnsAddr, secret, subscriber, callingNumber string) (*Session, error) {
	return m.createSession(LNSConfig{Address: lnsAddr, Secret: secret}, subscriber, callingNumber, false)
}

// CreateSessionOn is CreateSession for a subscriber that has a fallback LNS.
//
// It returns a *HeldDownError, with nothing sent, while the LNS is marked
// unreachable. The mark is set in two cases: the set-up of a new tunnel fails,
// or a call that waited for the set-up of a new tunnel finds that tunnel lost
// before the call is placed, whatever closed it (an ICRQ that the LNS never
// acknowledges, or a StopCCN from the LNS). A tunnel that was already up when
// the call came sets no mark when it is lost: that proves nothing about a new
// SCCRQ. The mark ends after the hold-down time, and the next session then
// tests the LNS again. A new tunnel that comes up removes it.
//
// A *CallRefusedError means that the LNS is reachable and refused this call;
// the caller must not go to a fallback for it.
//
// One call can take two retransmission schedules: one for an ICRQ that a tunnel
// which was already up never acknowledges, and one for the set-up of the new
// tunnel that createSession then tries. With the short budget that is 14 s.
func (m *TunnelManager) CreateSessionOn(lns LNSConfig, subscriber, callingNumber string) (*Session, error) {
	return m.createSession(lns, subscriber, callingNumber, true)
}

// createSession places one call on one LNS.
//
// The call rides the live tunnel, or waits for the set-up in progress, or
// starts one. When the call fails and the tunnel is left with no session and no
// other call in set-up, the tunnel is closed, so that an LNS does not hold an
// idle control connection for each call it refused.
//
// A tunnel that was already up and is found dead after the attempt gets one
// more attempt on a new tunnel: the old control connection was lost, which says
// nothing about the LNS. A tunnel that this call saw come up and that is dead
// after the attempt is not tried again.
//
// With holdDown set, the marks that CreateSessionOn describes are read and
// written. acquireTunnel reads the mark, so the second attempt honours a mark
// that was set after the first.
func (m *TunnelManager) createSession(lns LNSConfig, subscriber, callingNumber string, holdDown bool) (*Session, error) {
	key := tunnelCacheKey(lns.Address, lns.Secret)
	for attempt := 0; ; attempt++ {
		t, fresh, err := m.acquireTunnel(key, lns, holdDown)
		if err != nil {
			return nil, err
		}

		session, err := t.CreateSession(subscriber, callingNumber)
		if err == nil {
			m.releaseTunnel(key, t, false)
			m.logger.Info("L2TP session established",
				zap.String("lns", lns.Address),
				zap.Uint16("tunnelID", t.localTunnelID),
				zap.Uint16("sessionID", session.localSessionID),
				zap.String("subscriber", subscriber))
			return session, nil
		}
		err = fmt.Errorf("create session to %s: %w", lns.Address, err)
		lost := !t.Alive()
		m.releaseTunnel(key, t, true)

		var refused *CallRefusedError
		if !lost || errors.As(err, &refused) {
			return nil, err
		}
		if !fresh && attempt == 0 {
			m.logger.Info("L2TP tunnel was lost during call set-up, trying the LNS again on a new tunnel",
				zap.String("lns", lns.Address),
				zap.String("subscriber", subscriber),
				zap.Error(err))
			continue
		}
		if holdDown && fresh {
			m.markUnreachable(key, lns.Address, t, err)
		}
		return nil, err
	}
}

// heldDownLocked returns a *HeldDownError while the mark of an LNS stands, and
// nil otherwise. The caller holds m.mu.
func (m *TunnelManager) heldDownLocked(key, lnsAddr string) *HeldDownError {
	mark, ok := m.heldDown[key]
	if !ok || !time.Now().Before(mark.until) {
		return nil
	}
	return &HeldDownError{LNS: lnsAddr, Until: mark.until, Cause: mark.err}
}

// markUnreachable starts the hold-down of an LNS for a new tunnel, lost, that
// came up and was lost again before its first call was placed. Every caller
// that was on that tunnel reports it; the first report sets the mark and the
// others find it standing.
//
// The report is about lost and about nothing newer. When another tunnel to the
// LNS is alive, the LNS is reachable and no mark is set. When a set-up is in
// progress, its result decides: the report makes a failure of that set-up mark
// the LNS, and sets nothing itself. So an LNS never has a mark and a live
// tunnel together.
func (m *TunnelManager) markUnreachable(key, lnsAddr string, lost *Tunnel, cause error) {
	m.mu.Lock()
	if live, ok := m.tunnels[key]; ok && live != lost && live.Alive() {
		m.mu.Unlock()
		return
	}
	if d, ok := m.dials[key]; ok {
		d.holdDown = true
		m.mu.Unlock()
		return
	}
	hold, marked := m.markLocked(key, cause)
	m.mu.Unlock()
	if marked {
		m.logMarked(lnsAddr, cause, hold)
	}
}

// markLocked sets the mark of an LNS, with m.mu held, and reports whether it
// did. It does nothing while a mark stands, so one outage is one mark and one
// log line, and nothing after Close. A mark that has run out is renewed and
// keeps the time of the first failure.
func (m *TunnelManager) markLocked(key string, cause error) (hold time.Duration, marked bool) {
	hold = m.HoldDown
	if hold <= 0 {
		hold = defaultHoldDown
	}
	now := time.Now()
	prev, had := m.heldDown[key]
	if m.closed || errors.Is(cause, errManagerClosed) || (had && now.Before(prev.until)) {
		return hold, false
	}
	mark := lnsMark{since: now, until: now.Add(hold), err: cause.Error()}
	if had {
		mark.since = prev.since
	}
	m.heldDown[key] = mark
	return hold, true
}

func (m *TunnelManager) logMarked(lnsAddr string, cause error, hold time.Duration) {
	m.logger.Warn("LNS marked unreachable",
		zap.String("lns", lnsAddr),
		zap.Error(cause),
		zap.Duration("holdDown", hold))
}

func tunnelCacheKey(lnsAddr, secret string) string {
	return lnsAddr + "\x00" + secret
}

// acquireTunnel returns a tunnel to the LNS for one call and takes a lease on
// it, which the caller gives back with releaseTunnel. It returns the live
// tunnel, or waits for the set-up in progress, or runs one itself. fresh
// reports that this call waited for a new set-up, so that its result -- the
// tunnel or the error -- is evidence about the LNS as it is now. The manager's
// lock is never held during network I/O.
//
// holdDown says that this caller has a fallback. Such a caller gets a
// *HeldDownError while the mark of the LNS stands and no tunnel to it is alive.
// The mark is read in the lock step that joins or starts a set-up, and a set-up
// that fails with such a caller waiting sets the mark in the lock step that
// ends it, so no caller with a fallback can start a second set-up to an LNS
// that was just marked.
func (m *TunnelManager) acquireTunnel(key string, lns LNSConfig, holdDown bool) (t *Tunnel, fresh bool, err error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false, errManagerClosed
	}
	if live, ok := m.tunnels[key]; ok && live.Alive() {
		m.leases[live]++
		m.mu.Unlock()
		return live, false, nil
	}
	delete(m.tunnels, key)
	if holdDown {
		if held := m.heldDownLocked(key, lns.Address); held != nil {
			m.mu.Unlock()
			return nil, false, held
		}
	}

	d, joined := m.dials[key]
	if joined {
		d.waiters++
		d.holdDown = d.holdDown || holdDown
		m.mu.Unlock()
	} else {
		d = &pendingDial{done: make(chan struct{}), waiters: 1, holdDown: holdDown}
		m.dials[key] = d
		tid := m.nextTID
		m.nextTID++
		if m.nextTID == 0 {
			m.nextTID = 1
		}
		_, fast := m.fastLNS[key]
		m.mu.Unlock()
		m.dial(key, lns, tid, fast, d)
	}

	<-d.done
	if d.err != nil {
		return nil, true, d.err
	}
	return d.t, true, nil
}

// dial runs one tunnel set-up and publishes its result to every caller that
// waits on d. A tunnel that comes up is registered with one lease for each
// waiter in the same step, so that no caller can close it as idle before
// another waiter has placed its call. Coming up also ends the hold-down of the
// LNS, whichever caller asked for the tunnel.
//
// A set-up that finishes after Close is not registered: it would be a live
// tunnel that nothing ever tears down.
func (m *TunnelManager) dial(key string, lns LNSConfig, tid uint16, fast bool, d *pendingDial) {
	t, err := m.establishTunnel(key, lns, tid, fast)

	var orphan *Tunnel
	var mark lnsMark
	var wasHeldDown, marked bool
	var hold time.Duration
	m.mu.Lock()
	if current, ok := m.dials[key]; ok && current == d {
		delete(m.dials, key)
	}
	switch {
	case err != nil:
		d.err = err
		if d.holdDown {
			hold, marked = m.markLocked(key, err)
		}
	case m.closed:
		d.err = errManagerClosed
		orphan = t
	default:
		d.t = t
		m.tunnels[key] = t
		m.leases[t] = d.waiters
		mark, wasHeldDown = m.heldDown[key]
		delete(m.heldDown, key)
	}
	m.mu.Unlock()

	if orphan != nil {
		orphan.Close()
	}
	if marked {
		m.logMarked(lns.Address, err, hold)
	}
	if wasHeldDown {
		m.logger.Info("LNS reachable again",
			zap.String("lns", lns.Address),
			zap.Duration("downFor", time.Since(mark.since)))
	}
	close(d.done)
}

// establishTunnel opens the socket and runs the tunnel handshake. fast selects
// the short retransmission budget of SetFastSetup, which lowers ctrlRetries and
// leaves keepRetries at the full count.
func (m *TunnelManager) establishTunnel(key string, lns LNSConfig, tid uint16, fast bool) (*Tunnel, error) {
	conn, err := net.Dial("udp", lns.Address)
	if err != nil {
		return nil, fmt.Errorf("dial LNS %s: %w", lns.Address, err)
	}

	var secretBytes []byte
	if lns.Secret != "" {
		secretBytes = []byte(lns.Secret)
	}

	t := newTunnel(conn, tid, m.hostname, secretBytes, m.helloInterval, m.logger)
	if m.ControlRetryBase > 0 {
		t.ctrlBase = m.ControlRetryBase
	}
	if m.ControlRetryCap > 0 {
		t.ctrlCap = m.ControlRetryCap
	}
	if fast {
		t.ctrlRetries = fastSetupRetries
		if m.FastSetupRetries > 0 {
			t.ctrlRetries = m.FastSetupRetries
		}
	}
	t.onClose = func() {
		m.mu.Lock()
		if existing, ok := m.tunnels[key]; ok && existing == t {
			delete(m.tunnels, key)
		}
		m.mu.Unlock()
	}

	if err := t.Establish(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("establish tunnel to %s: %w", lns.Address, err)
	}

	m.logger.Info("L2TP tunnel established",
		zap.String("lns", lns.Address),
		zap.Uint16("tunnelID", tid))
	return t, nil
}

// releaseTunnel gives back the lease that acquireTunnel took. With closeIfIdle,
// which is how a failed call releases, a tunnel that is left with no session
// and no other lease is closed: nothing else would ever close it, because a
// tunnel is otherwise torn down by its last session ending.
func (m *TunnelManager) releaseTunnel(key string, t *Tunnel, closeIfIdle bool) {
	m.mu.Lock()
	remaining := m.leases[t] - 1
	if remaining > 0 {
		m.leases[t] = remaining
	} else {
		delete(m.leases, t)
	}
	idle := closeIfIdle && remaining <= 0 && t.Alive() && t.SessionCount() == 0
	if idle {
		if existing, ok := m.tunnels[key]; ok && existing == t {
			delete(m.tunnels, key)
		}
	}
	m.mu.Unlock()

	if idle {
		m.logger.Info("closing L2TP tunnel left with no session after a failed call",
			zap.Uint16("tunnelID", t.localTunnelID))
		t.Close()
	}
}

// errManagerClosed is what every call for a session gets after Close.
var errManagerClosed = errors.New("l2tp: tunnel manager is closed")

// Close tears down every tunnel, which sends each LNS a StopCCN so it can
// release the sessions immediately instead of waiting out its HELLO timeout.
// A tunnel set-up that is still in progress runs to its end. A tunnel that
// comes up is closed by dial and its callers get errManagerClosed; a set-up
// that fails gives its callers its own error.
//
// It satisfies io.Closer so it can be chained into the server's Cleanup hook;
// see fillPPPConfigL2TP.
func (m *TunnelManager) Close() error {
	m.mu.Lock()
	m.closed = true
	tunnels := make([]*Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		tunnels = append(tunnels, t)
	}
	m.tunnels = make(map[string]*Tunnel)
	m.dials = make(map[string]*pendingDial)
	m.leases = make(map[*Tunnel]int)
	m.heldDown = make(map[string]lnsMark)
	m.mu.Unlock()

	for _, t := range tunnels {
		t.Close()
	}
	return nil
}

// LNSConfig holds configuration for a single LNS endpoint.
type LNSConfig struct {
	Address string
	Secret  string
	Weight  int
}

// IDRouter maps a subscriber's Hysteria2 authentication identity to an LNS group.
//
// A classic LAC answers an anonymous dial-in and has to run PPP authentication
// just to learn who is calling, then routes on the realm in that username. This
// one does not: the subscriber has already authenticated to Hysteria2 before a
// single PPP frame moves, so the identity is known before the tunnel is chosen
// and the LAC never needs to terminate PPP at all.
type IDRouter struct {
	rules []routeRule
}

type routeRule struct {
	pattern string
	group   string
}

// RouteRule is a configuration-level identity routing rule.
type RouteRule struct {
	Pattern string
	Group   string
}

// NewIDRouter creates a router from a list of pattern->group mappings.
// Rules are evaluated in order; first match wins.
func NewIDRouter(rules []RouteRule) *IDRouter {
	rr := &IDRouter{}
	for _, r := range rules {
		rr.rules = append(rr.rules, routeRule{pattern: r.Pattern, group: r.Group})
	}
	return rr
}

// Match finds the LNS group for an identity. Returns empty string if no rule
// matches, which the caller must treat as "refuse the session" rather than
// "pick something": routing a subscriber to an arbitrary LNS is worse than
// telling them their account is not configured.
func (r *IDRouter) Match(id string) string {
	for _, rule := range r.rules {
		if matchPattern(rule.pattern, id) {
			return rule.group
		}
	}
	return ""
}

// matchPattern matches an identity against a pattern.
//
//	"*"          matches every identity, including the empty one
//	"*<suffix>"  matches any identity ending in suffix, e.g. "*@ispa.net"
//	anything else is an exact match
//
// The suffix form requires something before the suffix, so "*@ispa.net" does not
// match the bare identity "@ispa.net".
func matchPattern(pattern, id string) bool {
	if pattern == "*" {
		return true
	}
	if pattern == id {
		return true
	}
	if len(pattern) > 1 && pattern[0] == '*' {
		suffix := pattern[1:]
		return len(id) > len(suffix) && id[len(id)-len(suffix):] == suffix
	}
	return false
}

// LoadBalancer provides weighted round-robin selection across LNS groups.
type LoadBalancer struct {
	groups map[string]*lbGroup
}

type lbGroup struct {
	flatList []LNSConfig
	// distinct is the group's LNSes in configuration order, each one time.
	distinct []LNSConfig
	counter  atomic.Uint64
}

// sameLNS reports whether two entries name one LNS. Address and secret together
// are what a tunnel is keyed on, so they are what makes an LNS distinct here.
func sameLNS(a, b LNSConfig) bool {
	return a.Address == b.Address && a.Secret == b.Secret
}

// NewLoadBalancer creates a load balancer from group configurations.
func NewLoadBalancer(groups map[string][]LNSConfig) *LoadBalancer {
	lb := &LoadBalancer{groups: make(map[string]*lbGroup)}
	for name, lnsList := range groups {
		g := &lbGroup{}
		for _, lns := range lnsList {
			w := lns.Weight
			if w <= 0 {
				w = 1
			}
			for range w {
				g.flatList = append(g.flatList, lns)
			}
			if !slices.ContainsFunc(g.distinct, func(known LNSConfig) bool { return sameLNS(known, lns) }) {
				g.distinct = append(g.distinct, lns)
			}
		}
		lb.groups[name] = g
	}
	return lb
}

// Candidates returns every LNS of a group, each one time, in the order in which
// a session with this key must try them.
//
// The first is the LNS that PickSticky gives, so a group in which nothing fails
// behaves the same with or without a fallback. Each later rank r is chosen from
// the weighted list with every entry of the LNSes already ranked removed, at
// index FNV-32a(key, 0x00, r as two octets big endian) modulo its length, so
// weight is honoured at every rank.
//
// The order is a function of the configuration and the key alone. Every LAC
// that serves the same subscribers must therefore have the same list for the
// group -- the same entries in the same order, with the same address text and
// the same weights -- or the links of one subscriber land on different LNSes
// and cannot form one Multilink bundle. Fingerprint lets an operator compare.
//
// An empty key carries no affinity: the first LNS comes from the round-robin
// counter, which this call moves by one, and the others follow in configuration
// order.
func (lb *LoadBalancer) Candidates(group, key string) ([]LNSConfig, bool) {
	first, ok := lb.PickSticky(group, key)
	if !ok {
		return nil, false
	}
	g := lb.groups[group]
	ranked := make([]LNSConfig, 0, len(g.distinct))
	ranked = append(ranked, first)
	if key == "" {
		for _, lns := range g.distinct {
			if !sameLNS(lns, first) {
				ranked = append(ranked, lns)
			}
		}
		return ranked, true
	}

	remaining := make([]LNSConfig, 0, len(g.flatList))
	for _, lns := range g.flatList {
		if !sameLNS(lns, first) {
			remaining = append(remaining, lns)
		}
	}
	for rank := uint16(1); len(remaining) > 0; rank++ {
		h := fnv.New32a()
		_, _ = h.Write([]byte(key))
		_, _ = h.Write([]byte{0x00, byte(rank >> 8), byte(rank)})
		next := remaining[h.Sum32()%uint32(len(remaining))]
		ranked = append(ranked, next)
		remaining = slices.DeleteFunc(remaining, func(lns LNSConfig) bool { return sameLNS(lns, next) })
	}
	return ranked, true
}

// Fingerprint returns a short value for the comparison of the weighted LNS list
// of a group between LACs: FNV-32a, in hexadecimal, of each address of that
// list followed by a zero octet. Equal lists give equal values. The value
// covers the order, the address text and the weights. It does not cover the
// secrets, so it can be logged, and two entries that differ only in the secret
// are not visible in it. Different lists give different values with high
// probability and not with certainty: the value has 32 bits. It reports false
// for a group that is not known or has no LNS.
func (lb *LoadBalancer) Fingerprint(group string) (string, bool) {
	g, ok := lb.groups[group]
	if !ok || len(g.flatList) == 0 {
		return "", false
	}
	h := fnv.New32a()
	for _, lns := range g.flatList {
		_, _ = h.Write([]byte(lns.Address))
		_, _ = h.Write([]byte{0x00})
	}
	return fmt.Sprintf("%08x", h.Sum32()), true
}

// DistinctLNS returns how many different LNSes a group has, which is the number
// of candidates a session of that group can try. It reports false for a group
// that is not known.
func (lb *LoadBalancer) DistinctLNS(group string) (int, bool) {
	g, ok := lb.groups[group]
	if !ok {
		return 0, false
	}
	return len(g.distinct), true
}

// PickSticky selects an LNS from a group, keyed for session affinity.
//
// The key is the subscriber's Hysteria2 identity, so every link a subscriber
// brings up lands on the same LNS -- which is what lets the LNS bundle them into
// one Multilink PPP session. Weight is honoured because the group is flattened
// into one entry per unit of weight before hashing.
//
// An empty key falls back to round robin: it carries no affinity, and hashing it
// would send every keyless session to the same LNS.
func (lb *LoadBalancer) PickSticky(group, key string) (LNSConfig, bool) {
	g, ok := lb.groups[group]
	if !ok || len(g.flatList) == 0 {
		return LNSConfig{}, false
	}
	// An empty key carries no stickiness, so fall back to round robin rather than
	// sending every anonymous session to the same LNS.
	if key == "" {
		idx := g.counter.Add(1) - 1
		return g.flatList[idx%uint64(len(g.flatList))], true
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return g.flatList[h.Sum32()%uint32(len(g.flatList))], true
}
