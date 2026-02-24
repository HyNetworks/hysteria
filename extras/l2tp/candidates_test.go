package l2tp

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The order in which a session tries the LNSes of its group.
//
// Every LAC computes this order by itself, from its configuration and the
// subscriber's identity, and two LACs that disagree put the links of one
// subscriber on two LNSes. So the order is pinned here as fixed values, not only
// as properties: a change to it is a change every deployed LAC has to make at
// the same time.

func addresses(lnses []LNSConfig) []string {
	out := make([]string, 0, len(lnses))
	for _, lns := range lnses {
		out = append(out, lns.Address)
	}
	return out
}

func fourEqualLNSes() []LNSConfig {
	return []LNSConfig{
		{Address: "192.0.2.1:1701", Weight: 1},
		{Address: "192.0.2.2:1701", Weight: 1},
		{Address: "192.0.2.3:1701", Weight: 1},
		{Address: "192.0.2.4:1701", Weight: 1},
	}
}

func threeWeightedLNSes() []LNSConfig {
	return []LNSConfig{
		{Address: "192.0.2.1:1701", Weight: 3},
		{Address: "192.0.2.2:1701", Weight: 1},
		{Address: "192.0.2.3:1701", Weight: 2},
	}
}

// The first candidate is the LNS that a group without failover uses. If it were
// anything else, turning failover on would move subscribers that nothing was
// wrong with, and a LAC with it on would disagree with a LAC with it off.
func TestCandidatesFirstIsThePickStickyChoice(t *testing.T) {
	lb := NewLoadBalancer(map[string][]LNSConfig{
		"equal":    fourEqualLNSes(),
		"weighted": threeWeightedLNSes(),
	})
	for _, group := range []string{"equal", "weighted"} {
		for i := range 1000 {
			key := fmt.Sprintf("subscriber-%d@example.net", i)
			want, ok := lb.PickSticky(group, key)
			require.True(t, ok)
			got, ok := lb.Candidates(group, key)
			require.True(t, ok)
			require.Equal(t, want, got[0], "group %s, key %s", group, key)
		}
	}
}

// Every LNS of the group is a candidate exactly one time, whatever its weight:
// a session that could not try one of them has less redundancy than the
// operator configured, and one that tried an LNS twice wastes its time limit.
func TestCandidatesIsAPermutationOfTheDistinctLNSes(t *testing.T) {
	lb := NewLoadBalancer(map[string][]LNSConfig{
		"equal":    fourEqualLNSes(),
		"weighted": threeWeightedLNSes(),
	})
	for group, want := range map[string][]string{
		"equal":    {"192.0.2.1:1701", "192.0.2.2:1701", "192.0.2.3:1701", "192.0.2.4:1701"},
		"weighted": {"192.0.2.1:1701", "192.0.2.2:1701", "192.0.2.3:1701"},
	} {
		for i := range 200 {
			got, ok := lb.Candidates(group, fmt.Sprintf("subscriber-%d", i))
			require.True(t, ok)
			assert.ElementsMatch(t, want, addresses(got), "group %s", group)
		}
	}
}

// Two entries with the same address and secret are one LNS written twice: they
// share a tunnel, so trying the second after the first failed would try the
// same thing again. The same address with another secret is another tunnel and
// another candidate.
func TestCandidatesMergesEntriesThatNameOneLNS(t *testing.T) {
	lb := NewLoadBalancer(map[string][]LNSConfig{"g": {
		{Address: "192.0.2.1:1701", Secret: "s", Weight: 1},
		{Address: "192.0.2.2:1701", Secret: "s", Weight: 1},
		{Address: "192.0.2.1:1701", Secret: "s", Weight: 2},
		{Address: "192.0.2.1:1701", Secret: "other", Weight: 1},
	}})
	distinct, ok := lb.DistinctLNS("g")
	require.True(t, ok)
	assert.Equal(t, 3, distinct)
	for i := range 100 {
		got, ok := lb.Candidates("g", fmt.Sprintf("subscriber-%d", i))
		require.True(t, ok)
		require.Len(t, got, 3)
		seen := map[string]bool{}
		for _, lns := range got {
			seen[tunnelCacheKey(lns.Address, lns.Secret)] = true
		}
		assert.Len(t, seen, 3, "each candidate is a different tunnel")
	}
}

// oneHeavyLNS is a group in which the rule for the later ranks can be seen: when
// the first candidate is one of the light LNSes, three LNSes with different
// weights are left.
func oneHeavyLNS() []LNSConfig {
	return []LNSConfig{
		{Address: "192.0.2.1:1701", Weight: 5},
		{Address: "192.0.2.2:1701", Weight: 1},
		{Address: "192.0.2.3:1701", Weight: 1},
		{Address: "192.0.2.4:1701", Weight: 1},
	}
}

// The fixed values. They were computed apart from this code, from the rule in
// the doc comment of Candidates.
//
// In the groups "equal" and "weighted" a rule that ignores the weights at rank 1
// and later gives the same orders, so those vectors do not show that the weights
// are used there. The vectors of "heavy" for alice, carol@example.net, dave and
// walter do: for each of them the first candidate is a light LNS, and the choice
// from the three distinct LNSes that are left, without their weights, gives a
// different LNS at rank 1 (192.0.2.3, .3, .2 and .2 in that order). The vectors
// for bob and user start on the heavy LNS and are the same under both rules.
func TestCandidatesOrderIsFixed(t *testing.T) {
	lb := NewLoadBalancer(map[string][]LNSConfig{
		"equal":    fourEqualLNSes(),
		"weighted": threeWeightedLNSes(),
		"heavy":    oneHeavyLNS(),
	})
	tests := []struct {
		group string
		key   string
		want  []string
	}{
		{"equal", "alice", []string{"192.0.2.4:1701", "192.0.2.3:1701", "192.0.2.2:1701", "192.0.2.1:1701"}},
		{"equal", "bob", []string{"192.0.2.1:1701", "192.0.2.3:1701", "192.0.2.2:1701", "192.0.2.4:1701"}},
		{"equal", "user", []string{"192.0.2.3:1701", "192.0.2.4:1701", "192.0.2.1:1701", "192.0.2.2:1701"}},
		{"equal", "carol@example.net", []string{"192.0.2.2:1701", "192.0.2.3:1701", "192.0.2.4:1701", "192.0.2.1:1701"}},
		{"weighted", "alice", []string{"192.0.2.3:1701", "192.0.2.1:1701", "192.0.2.2:1701"}},
		{"weighted", "bob", []string{"192.0.2.1:1701", "192.0.2.3:1701", "192.0.2.2:1701"}},
		{"weighted", "user", []string{"192.0.2.1:1701", "192.0.2.3:1701", "192.0.2.2:1701"}},
		{"heavy", "alice", []string{"192.0.2.4:1701", "192.0.2.2:1701", "192.0.2.1:1701", "192.0.2.3:1701"}},
		{"heavy", "carol@example.net", []string{"192.0.2.2:1701", "192.0.2.1:1701", "192.0.2.4:1701", "192.0.2.3:1701"}},
		{"heavy", "dave", []string{"192.0.2.4:1701", "192.0.2.3:1701", "192.0.2.2:1701", "192.0.2.1:1701"}},
		{"heavy", "walter", []string{"192.0.2.3:1701", "192.0.2.1:1701", "192.0.2.2:1701", "192.0.2.4:1701"}},
		{"heavy", "bob", []string{"192.0.2.1:1701", "192.0.2.3:1701", "192.0.2.2:1701", "192.0.2.4:1701"}},
		{"heavy", "user", []string{"192.0.2.1:1701", "192.0.2.4:1701", "192.0.2.2:1701", "192.0.2.3:1701"}},
	}
	for _, tt := range tests {
		t.Run(tt.group+"/"+tt.key, func(t *testing.T) {
			for range 3 {
				got, ok := lb.Candidates(tt.group, tt.key)
				require.True(t, ok)
				assert.Equal(t, tt.want, addresses(got), "the order must be the same on every call")
			}
		})
	}
}

// An empty identity has no affinity to keep. Its sessions are spread by the
// round-robin counter, one step for each placement, and the fallbacks follow in
// the order the operator wrote them.
func TestCandidatesEmptyKeyRoundRobinsThenFollowsConfigurationOrder(t *testing.T) {
	lb := NewLoadBalancer(map[string][]LNSConfig{"g": fourEqualLNSes()})
	want := [][]string{
		{"192.0.2.1:1701", "192.0.2.2:1701", "192.0.2.3:1701", "192.0.2.4:1701"},
		{"192.0.2.2:1701", "192.0.2.1:1701", "192.0.2.3:1701", "192.0.2.4:1701"},
		{"192.0.2.3:1701", "192.0.2.1:1701", "192.0.2.2:1701", "192.0.2.4:1701"},
		{"192.0.2.4:1701", "192.0.2.1:1701", "192.0.2.2:1701", "192.0.2.3:1701"},
		{"192.0.2.1:1701", "192.0.2.2:1701", "192.0.2.3:1701", "192.0.2.4:1701"},
	}
	for i, w := range want {
		got, ok := lb.Candidates("g", "")
		require.True(t, ok)
		assert.Equal(t, w, addresses(got), "placement %d", i)
	}
}

func TestCandidatesUnknownOrEmptyGroup(t *testing.T) {
	lb := NewLoadBalancer(map[string][]LNSConfig{"empty": {}})
	for _, group := range []string{"empty", "missing"} {
		got, ok := lb.Candidates(group, "alice")
		assert.False(t, ok, "group %s", group)
		assert.Nil(t, got)
		_, ok = lb.Fingerprint(group)
		assert.False(t, ok, "a group with no LNS has nothing to fingerprint")
	}
	n, ok := lb.DistinctLNS("empty")
	assert.True(t, ok, "a group that is configured with no LNS is known")
	assert.Zero(t, n)
	_, ok = lb.DistinctLNS("missing")
	assert.False(t, ok, "a group that is not configured has no number of LNSes")
}

// The fingerprint is what an operator compares between LACs. Equal lists give
// equal values, and the value moves with the order of the list, the address
// text and the weights. It does not cover the secrets: a secret in it would put
// a value derived from a credential into the log, so two entries that differ
// only in the secret are not visible in it. It has 32 bits, so two different
// lists give different values with high probability and not with certainty.
func TestFingerprintFollowsTheWeightedListAndNothingElse(t *testing.T) {
	fingerprint := func(lnses []LNSConfig) string {
		fp, ok := NewLoadBalancer(map[string][]LNSConfig{"g": lnses}).Fingerprint("g")
		require.True(t, ok)
		return fp
	}
	base := fingerprint(fourEqualLNSes())
	assert.Equal(t, "5de5722d", base)
	assert.Equal(t, "9954ff04", fingerprint(threeWeightedLNSes()))
	assert.Equal(t, base, fingerprint(fourEqualLNSes()), "the same list gives the same value")

	reordered := fourEqualLNSes()
	reordered[0], reordered[1] = reordered[1], reordered[0]
	assert.NotEqual(t, base, fingerprint(reordered), "the order of the list is part of the selection")

	reweighted := fourEqualLNSes()
	reweighted[2].Weight = 2
	assert.NotEqual(t, base, fingerprint(reweighted), "so is each weight")

	respelled := fourEqualLNSes()
	respelled[3].Address = "lns4.example.net:1701"
	assert.NotEqual(t, base, fingerprint(respelled), "and the address as it is written")

	withSecrets := fourEqualLNSes()
	for i := range withSecrets {
		withSecrets[i].Secret = "hunter2"
	}
	assert.Equal(t, base, fingerprint(withSecrets), "a secret must not change what is logged")
}
