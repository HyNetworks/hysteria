package cmd

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/l2tp"
	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"go.uber.org/zap"
)

func (c *serverConfig) fillPPPConfig(hyConfig *server.Config) error {
	if !c.PPP.Enabled {
		return nil
	}

	mode := strings.ToLower(c.PPP.Mode)
	if mode == "" {
		mode = "local"
	}

	switch mode {
	case "local":
		return c.fillPPPConfigLocal(hyConfig)
	case "l2tp":
		return c.fillPPPConfigL2TP(hyConfig)
	default:
		return configError{Field: "ppp.mode", Err: fmt.Errorf("unsupported mode %q (must be \"local\" or \"l2tp\")", c.PPP.Mode)}
	}
}

func (c *serverConfig) fillPPPConfigLocal(hyConfig *server.Config) error {
	pppdPath := c.PPP.PPPDPath
	if pppdPath == "" {
		pppdPath = "/usr/sbin/pppd"
	}

	var pool *pppbridge.IPPool
	if c.PPP.IPv4Pool != "" {
		var err error
		pool, err = pppbridge.NewIPPool(c.PPP.IPv4Pool)
		if err != nil {
			return configError{Field: "ppp.ipv4Pool", Err: err}
		}
	}

	poolDesc := "(IPv6-only)"
	if c.PPP.IPv4Pool != "" {
		poolDesc = c.PPP.IPv4Pool
	}
	logger.Info("PPP enabled (local mode)",
		zap.String("ipv4Pool", poolDesc),
		zap.String("pppdPath", pppdPath),
		zap.Bool("sudo", c.PPP.Sudo),
		zap.Uint32("mtu", c.PPP.MTU))

	hyConfig.PPPRequestHandler = &pppbridge.ServerPPPHandler{
		PPPDPath:   pppdPath,
		PPPDArgs:   c.PPP.PPPDArgs,
		Sudo:       c.PPP.Sudo,
		IPv4Pool:   pool,
		DNS:        c.PPP.DNS,
		MTU:        int(c.PPP.MTU),
		Salamander: strings.EqualFold(c.Obfs.Type, "salamander"),
		Logger:     logger,
	}
	return nil
}

func (c *serverConfig) fillPPPConfigL2TP(hyConfig *server.Config) error {
	l2tpCfg := c.PPP.L2TP

	if l2tpCfg.Hostname == "" {
		l2tpCfg.Hostname = os.Getenv("HYSTERIA_LAC_HOSTNAME")
	}
	if l2tpCfg.Hostname == "" {
		l2tpCfg.Hostname, _ = os.Hostname()
	}
	// Only reachable on a host that has no name of its own and was given none:
	// the SCCRQ carries this to the LNS, which records it, so a nameless LAC is
	// refused at startup rather than being invisible in the LNS's logs.
	if l2tpCfg.Hostname == "" {
		return configError{Field: "ppp.l2tp.hostname", Err: fmt.Errorf("hostname is required but could not be determined")}
	}

	// Validate groups
	if len(l2tpCfg.Groups) == 0 {
		return configError{Field: "ppp.l2tp.groups", Err: fmt.Errorf("at least one LNS group is required")}
	}
	lbGroups := make(map[string][]l2tp.LNSConfig)
	groupNames := slices.Sorted(maps.Keys(l2tpCfg.Groups))
	for _, name := range groupNames {
		group := l2tpCfg.Groups[name]
		if len(group.LNS) == 0 {
			return configError{Field: fmt.Sprintf("ppp.l2tp.groups.%s.lns", name), Err: fmt.Errorf("at least one LNS is required")}
		}
		for _, lns := range group.LNS {
			if lns.Address == "" {
				return configError{Field: fmt.Sprintf("ppp.l2tp.groups.%s.lns.address", name), Err: fmt.Errorf("LNS address is required")}
			}
			w := lns.Weight
			if w <= 0 {
				w = 1
			}
			lbGroups[name] = append(lbGroups[name], l2tp.LNSConfig{
				Address: lns.Address,
				Secret:  lns.Secret,
				Weight:  w,
			})
		}
	}

	// Validate identity routes
	if len(l2tpCfg.Routes) == 0 {
		return configError{Field: "ppp.l2tp.routes", Err: fmt.Errorf("at least one route is required")}
	}
	var routeRules []l2tp.RouteRule
	for _, route := range l2tpCfg.Routes {
		if route.ID == "" {
			return configError{Field: "ppp.l2tp.routes.id", Err: fmt.Errorf("route id is required (use \"*\" to match every identity)")}
		}
		if _, ok := l2tpCfg.Groups[route.Group]; !ok {
			return configError{Field: "ppp.l2tp.routes.group", Err: fmt.Errorf("route references unknown group %q", route.Group)}
		}
		routeRules = append(routeRules, l2tp.RouteRule{Pattern: route.ID, Group: route.Group})
	}

	helloInterval := time.Duration(l2tpCfg.HelloInterval) * time.Second

	lb := l2tp.NewLoadBalancer(lbGroups)
	failover := make(map[string]bool)
	var failoverLNS []l2tp.LNSConfig
	var failoverWithoutFallback []string
	for _, name := range groupNames {
		if !l2tpCfg.Groups[name].Failover {
			continue
		}
		distinct, ok := lb.DistinctLNS(name)
		if !ok {
			return configError{Field: fmt.Sprintf("ppp.l2tp.groups.%s", name), Err: fmt.Errorf("the group is not known to the load balancer")}
		}
		if distinct < 2 {
			failoverWithoutFallback = append(failoverWithoutFallback, name)
			continue
		}
		failover[name] = true
		failoverLNS = append(failoverLNS, lbGroups[name]...)
	}

	tm := l2tp.NewTunnelManager(l2tpCfg.Hostname, helloInterval, logger)
	rr := l2tp.NewIDRouter(routeRules)
	tm.SetFastSetup(failoverLNS)

	logger.Info("PPP enabled (L2TP mode)",
		zap.String("hostname", l2tpCfg.Hostname),
		zap.Int("helloInterval", l2tpCfg.HelloInterval),
		zap.Int("groups", len(l2tpCfg.Groups)),
		zap.Int("routes", len(l2tpCfg.Routes)))
	logger.Info(l2tpClearTextNotice)
	if err := logL2TPGroups(groupNames, lb, failover, strings.EqualFold(c.Auth.Type, "password")); err != nil {
		return configError{Field: "ppp.l2tp.groups", Err: err}
	}
	for _, name := range failoverWithoutFallback {
		logger.Warn(l2tpFailoverWithoutFallbackWarning, zap.String("group", name))
	}
	logL2TPLNSes(groupNames, lbGroups)

	hyConfig.PPPRequestHandler = &pppbridge.L2TPPPPHandler{
		TunnelManager: tm,
		IDRouter:      rr,
		LoadBalancer:  lb,
		Logger:        logger,
		Failover:      failover,
	}

	// Tear the tunnels down when the server closes. Without this the LNS is left
	// holding sessions for subscribers that are already gone until its own HELLO
	// timeout expires, and the tunnel goroutines outlive the server. fillConn runs
	// earlier in the chain and may already have set a Cleanup, so chain onto it
	// rather than replacing it.
	hyConfig.Cleanup = chainCloser(hyConfig.Cleanup, tm)
	return nil
}

const (
	// l2tpSharedIdentityWarning is logged for a group with more than one LNS
	// when every client authenticates with the one shared password.
	l2tpSharedIdentityWarning = "auth.type password gives every client the same identity, " +
		"so one LNS of this group carries every session and the others are used only as fallbacks when failover is on; " +
		"use auth.type userpass, http or command to distribute subscribers over the group " +
		"(an http or command back end that returns an empty identity gets round robin, " +
		"which puts the links of one subscriber on different LNSes)"
	// l2tpSharedIdentityMultilink is added to it for a group with failover.
	l2tpSharedIdentityMultilink = "; with failover on, every subscriber follows the first attempt: " +
		"inside one LAC a session counts on an LNS from the start of its attempt there, " +
		"a new session first tries the LNS that has most sessions of its identity, up or in set-up, " +
		"and it goes to the preferred LNS only when its identity has none; " +
		"over several LACs the links of one Multilink bundle can end on different LNSes after a recovery, " +
		"and then a link cannot join until the bundle is restarted"
	// l2tpFailoverWithoutFallbackWarning is logged for a group that sets
	// failover and has one LNS.
	l2tpFailoverWithoutFallbackWarning = "failover is set on a group with one LNS and has no effect for that group: " +
		"its sessions have no other LNS to go to, so the LNS keeps the full set-up schedule and is never passed over"
)

// logL2TPGroups writes what an operator must know about each group at start-up,
// in the order of the group names. It returns an error for a group whose
// fingerprint or number of LNSes the load balancer does not know, and logs no
// value in place of one.
//
// The fingerprint covers the weighted LNS list in the order it was written.
// LACs that serve the same subscribers must log the same value for a group, or
// they do not choose the same LNS for one identity.
//
// sharedIdentity says that every client has the same identity, which is the
// case for auth.type password. A group with more than one LNS then gets a
// warning, because the configuration looks like load distribution and is not.
func logL2TPGroups(names []string, lb *l2tp.LoadBalancer, failover map[string]bool, sharedIdentity bool) error {
	for _, name := range slices.Sorted(slices.Values(names)) {
		fingerprint, ok := lb.Fingerprint(name)
		if !ok {
			return fmt.Errorf("the LNS list of group %q has no fingerprint", name)
		}
		distinct, ok := lb.DistinctLNS(name)
		if !ok {
			return fmt.Errorf("the number of LNSes of group %q is not known", name)
		}
		logger.Info("PPP L2TP group",
			zap.String("group", name),
			zap.Int("lns", distinct),
			zap.Bool("failover", failover[name]),
			zap.String("lnsListFingerprint", fingerprint))
		if !sharedIdentity || distinct < 2 {
			continue
		}
		warning := l2tpSharedIdentityWarning
		if failover[name] {
			warning += l2tpSharedIdentityMultilink
		}
		logger.Warn(warning, zap.String("group", name), zap.Int("lns", distinct))
	}
	return nil
}

// l2tpClearTextNotice is logged one time at each start in l2tp mode. The leg to
// the LNS is the one part of a subscriber's path that this server does not
// encrypt, and an operator must not have to read the source to learn that.
const l2tpClearTextNotice = "L2TP carries PPP frames to each LNS in clear text; protect that path outside this server"

// logL2TPLNSes writes one line for each LNS entry of each group, in the order
// of the group names and then of the configuration.
//
// tunnelAuth says whether the entry has a secret, and so whether the two ends
// authenticate each other when the tunnel is set up. It is a field and not a
// warning: a tunnel without a secret on a protected interconnect is a
// legitimate configuration, and a secret protects nothing after the set-up. The
// secret itself is never logged.
func logL2TPLNSes(names []string, groups map[string][]l2tp.LNSConfig) {
	for _, name := range names {
		for _, lns := range groups[name] {
			logger.Info("L2TP LNS configured",
				zap.String("group", name),
				zap.String("address", lns.Address),
				zap.Bool("tunnelAuth", lns.Secret != ""))
		}
	}
}

// chainCloser returns an io.Closer that closes each of its arguments, skipping
// nils and collecting every error rather than stopping at the first.
func chainCloser(closers ...io.Closer) io.Closer {
	var kept []io.Closer
	for _, c := range closers {
		if c != nil {
			kept = append(kept, c)
		}
	}
	if len(kept) == 1 {
		return kept[0]
	}
	return closerFunc(func() error {
		var err error
		for _, c := range kept {
			err = errors.Join(err, c.Close())
		}
		return err
	})
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }
