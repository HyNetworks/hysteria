package cmd

import (
	"testing"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/l2tp"
	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// The failover setting of an LNS group, and what the server says at start-up
// about a group whose configuration promises more than it gives.

// withObservedLogger installs a logger whose output the test can read.
func withObservedLogger(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zap.InfoLevel)
	prev := logger
	logger = zap.New(core)
	t.Cleanup(func() { logger = prev })
	return logs
}

// twoGroupLAC is a LAC with a group of two LNSes that has failover, and a group
// of two that does not.
func twoGroupLAC(authType string) *serverConfig {
	c := l2tpServer()
	c.Auth.Type = authType
	c.PPP.L2TP.Groups = map[string]pppL2TPGroupConfig{
		"resilient": {
			LNS: []pppLNSConfig{
				{Address: "198.51.100.1:1701", Secret: "s"},
				{Address: "198.51.100.2:1701", Secret: "s"},
			},
			Failover: true,
		},
		"plain": {
			LNS: []pppLNSConfig{
				{Address: "198.51.100.3:1701"},
				{Address: "198.51.100.4:1701"},
			},
		},
		"single": {
			LNS: []pppLNSConfig{{Address: "198.51.100.5:1701"}},
		},
	}
	c.PPP.L2TP.Routes = []pppRouteConfig{{ID: "*", Group: "resilient"}}
	return c
}

func fillL2TP(t *testing.T, c *serverConfig) *pppbridge.L2TPPPPHandler {
	t.Helper()
	var hy server.Config
	require.NoError(t, c.fillPPPConfig(&hy))
	t.Cleanup(func() { _ = hy.Cleanup.Close() })
	h, ok := hy.PPPRequestHandler.(*pppbridge.L2TPPPPHandler)
	require.True(t, ok)
	return h
}

// Failover is a property of the group, off unless the operator turns it on, and
// the handler has to be told which groups have it.
func TestFillPPPConfigL2TPPassesFailoverToTheHandler(t *testing.T) {
	withObservedLogger(t)
	h := fillL2TP(t, twoGroupLAC("userpass"))

	assert.True(t, h.Failover["resilient"])
	assert.False(t, h.Failover["plain"], "a group that does not ask for failover does not get it")
	assert.False(t, h.Failover["single"])

	withObservedLogger(t)
	untouched := fillL2TP(t, l2tpServer())
	assert.False(t, untouched.Failover["core"], "an existing configuration keeps the behaviour it had")
}

// Failover needs somewhere to go. A group with one LNS has no other LNS to
// place a session on, so the setting has no effect there: the handler is not
// told that the group has failover, and the operator is told one time. Two
// entries with one address and one secret are one LNS.
func TestFillPPPConfigL2TPIgnoresFailoverOnAGroupWithOneLNS(t *testing.T) {
	c := twoGroupLAC("userpass")
	c.PPP.L2TP.Groups["single"] = pppL2TPGroupConfig{
		LNS:      []pppLNSConfig{{Address: "198.51.100.5:1701"}},
		Failover: true,
	}
	c.PPP.L2TP.Groups["doubled"] = pppL2TPGroupConfig{
		LNS: []pppLNSConfig{
			{Address: "198.51.100.6:1701", Secret: "s", Weight: 1},
			{Address: "198.51.100.6:1701", Secret: "s", Weight: 2},
		},
		Failover: true,
	}
	logs := withObservedLogger(t)
	h := fillL2TP(t, c)

	assert.True(t, h.Failover["resilient"], "a group with two LNSes keeps its failover")
	assert.False(t, h.Failover["single"])
	assert.False(t, h.Failover["doubled"])

	warnings := logs.FilterLevelExact(zapcore.WarnLevel).All()
	require.Len(t, warnings, 2, "one for each group whose failover has no effect")
	var groups []string
	for _, w := range warnings {
		assert.Equal(t, l2tpFailoverWithoutFallbackWarning, w.Message)
		group, ok := w.ContextMap()["group"].(string)
		require.True(t, ok)
		groups = append(groups, group)
	}
	assert.Equal(t, []string{"doubled", "single"}, groups, "in the order of the names")
	assert.Contains(t, l2tpFailoverWithoutFallbackWarning, "no effect")

	for _, e := range logs.FilterMessage("PPP L2TP group").All() {
		fields := e.ContextMap()
		if fields["group"] == "single" || fields["group"] == "doubled" {
			assert.Equal(t, false, fields["failover"], "group %v is logged as it behaves", fields["group"])
		}
	}
}

// Each group is logged with a fingerprint of its LNS list, which is what an
// operator compares between LACs. It must not depend on the order in which the
// groups happen to be visited.
func TestFillPPPConfigL2TPLogsEachGroupWithAFingerprint(t *testing.T) {
	logs := withObservedLogger(t)
	fillL2TP(t, twoGroupLAC("userpass"))

	groups := logs.FilterMessage("PPP L2TP group").All()
	require.Len(t, groups, 3)
	var names []string
	fingerprints := map[string]string{}
	for _, e := range groups {
		fields := e.ContextMap()
		name, ok := fields["group"].(string)
		require.True(t, ok)
		fp, ok := fields["lnsListFingerprint"].(string)
		require.True(t, ok)
		names = append(names, name)
		fingerprints[name] = fp
		assert.Len(t, fp, 8)
	}
	assert.Equal(t, []string{"plain", "resilient", "single"}, names, "in the order of the names")
	assert.NotEqual(t, fingerprints["plain"], fingerprints["resilient"])

	again := withObservedLogger(t)
	fillL2TP(t, twoGroupLAC("userpass"))
	for _, e := range again.FilterMessage("PPP L2TP group").All() {
		fields := e.ContextMap()
		assert.Equal(t, fingerprints[fields["group"].(string)], fields["lnsListFingerprint"],
			"the same list gives the same fingerprint on every start")
	}
}

// With one shared password every client has the same identity, so a group of
// several LNSes sends every session to one of them. That looks like load
// distribution in the configuration and is not, so the operator is told, one
// time for each such group -- and told about Multilink where failover is on.
func TestFillPPPConfigL2TPWarnsAboutASharedIdentity(t *testing.T) {
	logs := withObservedLogger(t)
	fillL2TP(t, twoGroupLAC("Password"))

	warnings := logs.FilterLevelExact(zapcore.WarnLevel).All()
	require.Len(t, warnings, 2, "one for each group with more than one LNS, none for the group of one")
	byGroup := map[string]string{}
	for _, w := range warnings {
		group, ok := w.ContextMap()["group"].(string)
		require.True(t, ok)
		byGroup[group] = w.Message
	}
	require.Contains(t, byGroup, "plain")
	require.Contains(t, byGroup, "resilient")
	for group, msg := range byGroup {
		assert.Contains(t, msg, "every client the same identity", "group %s", group)
		assert.Contains(t, msg, "userpass, http or command", "group %s", group)
		assert.Contains(t, msg, "empty identity", "group %s", group)
	}
	assert.Contains(t, byGroup["resilient"], "Multilink")
	assert.Contains(t, byGroup["resilient"], "every subscriber follows the first attempt")
	assert.Contains(t, byGroup["resilient"], "a session counts on an LNS from the start of its attempt there")
	assert.Contains(t, byGroup["resilient"], "most sessions of its identity, up or in set-up")
	assert.Contains(t, byGroup["resilient"], "preferred LNS only when its identity has none")
	assert.Contains(t, byGroup["resilient"], "over several LACs")
	assert.NotContains(t, byGroup["plain"], "Multilink",
		"without failover no session of this group ever leaves its LNS")
}

// A group that the load balancer does not know has no fingerprint and no number
// of LNSes. The start-up log gives no value in place of one: the call reports
// an error and writes no line for that group.
func TestLogL2TPGroupsRefusesAGroupItCannotDescribe(t *testing.T) {
	logs := withObservedLogger(t)
	lb := l2tp.NewLoadBalancer(map[string][]l2tp.LNSConfig{
		"known": {{Address: "198.51.100.1:1701", Weight: 1}},
	})

	err := logL2TPGroups([]string{"known", "missing"}, lb, map[string]bool{}, false)
	require.Error(t, err)
	assert.ErrorContains(t, err, `"missing"`)
	for _, e := range logs.FilterMessage("PPP L2TP group").All() {
		assert.NotEqual(t, "missing", e.ContextMap()["group"])
	}

	require.NoError(t, logL2TPGroups([]string{"known"}, lb, map[string]bool{}, false))
}

// An authenticator that gives each subscriber an identity of its own spreads
// them over the group, and there is nothing to warn about.
func TestFillPPPConfigL2TPDoesNotWarnWhenIdentitiesDiffer(t *testing.T) {
	for _, authType := range []string{"userpass", "http", "command"} {
		t.Run(authType, func(t *testing.T) {
			logs := withObservedLogger(t)
			fillL2TP(t, twoGroupLAC(authType))
			assert.Zero(t, logs.FilterLevelExact(zapcore.WarnLevel).Len())
		})
	}
}
