package cmd

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// The parent selection rule is the whole of the risk in the route pin. Installing
// a route is one netlink call; choosing the wrong one to copy is how this feature
// turns from the thing that prevents a routing loop into the thing that causes
// one, and every test of pickRouteParent below is one way to choose wrongly.

// rtTypeBlackhole is the kernel's route type for a route that drops every packet
// it matches, written as a number so that the tests of the selection rule build
// on every platform.
const rtTypeBlackhole = 6

// readRoutePins reads a ledger for an assertion, and gives what could be read of
// one that could not be read to its end.
func readRoutePins(path string) []routePin {
	pins, _ := scanRoutePins(path)
	return pins
}

func cidr(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	require.NoError(t, err)
	return n
}

// A plain unicast route in main, out of a device that is not ours.
func candidate(dst *net.IPNet, gw, dev string, metric int) routeCandidate {
	c := routeCandidate{
		Family: routeFamilyV4,
		Dst:    dst,
		Dev:    dev,
		Metric: metric,
		Table:  rtTableMain,
		Type:   rtTypeUnicast,
	}
	if gw != "" {
		c.Gw = net.ParseIP(gw)
	}
	if dst != nil && dst.IP.To4() == nil {
		c.Family = routeFamilyV6
	}
	return c
}

// TestRouteParentLongestPrefixWins gives the more specific route the worse
// metric. Prefix length is compared first, as netifd compares it; a pin that
// follows the metric sends the server's packets to a next hop the kernel does
// not choose for them.
func TestRouteParentLongestPrefixWins(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	cands := []routeCandidate{
		candidate(nil, "192.0.2.1", "eth0", 0),
		candidate(cidr(t, "203.0.113.0/24"), "192.0.2.9", "eth1", 100),
	}

	parent, ok := pickRouteParent(cands, server, nil)
	require.True(t, ok)
	assert.Equal(t, "eth1", parent.Dev)
	assert.Equal(t, "192.0.2.9", parent.Gw.String())
}

func TestRouteParentLowerMetricBreaksATie(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	cands := []routeCandidate{
		candidate(nil, "192.0.2.1", "eth0", 30),
		candidate(nil, "198.51.100.1", "eth1", 10),
		candidate(nil, "198.51.100.254", "eth2", 20),
	}

	parent, ok := pickRouteParent(cands, server, nil)
	require.True(t, ok)
	assert.Equal(t, "eth1", parent.Dev)
}

// TestRouteParentExcludesHysteriaDevices lists the tunnel's own default as the
// better match: the same prefix length and the lower metric. A pin copied from it
// reaches the server through the tunnel that has to reach the server, which is
// the loop the pin prevents.
func TestRouteParentExcludesHysteriaDevices(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	cands := []routeCandidate{
		candidate(nil, "198.51.100.129", "hy-wan", 0),
		candidate(nil, "192.0.2.1", "eth0", 10),
	}

	parent, ok := pickRouteParent(cands, server, nil)
	require.True(t, ok)
	assert.Equal(t, "eth0", parent.Dev)
}

// TestRouteParentExcludesHysteriaDeviceNamedByAnInterface uses a tunnel device
// with no "hy-" in its name, which is what an operator who sets pppname gets. The
// device names from the meta files are what exclude it: with the list the uplink
// is the parent, and with no list the tunnel is chosen, because the prefix rule
// alone does not recognise it.
func TestRouteParentExcludesHysteriaDeviceNamedByAnInterface(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	cands := []routeCandidate{
		candidate(nil, "198.51.100.129", "tunnelA", 0),
		candidate(nil, "192.0.2.1", "eth0", 10),
	}
	ours := map[string]struct{}{"tunnelA": {}}

	parent, ok := pickRouteParent(cands, server, ours)
	require.True(t, ok)
	assert.Equal(t, "eth0", parent.Dev)

	parent, ok = pickRouteParent(cands, server, nil)
	require.True(t, ok)
	assert.Equal(t, "tunnelA", parent.Dev)
}

// TestRouteParentIgnoresAWrongTableRoute puts a default route in table 42 beside
// the default of main. The two tie on prefix length, so only the table check
// separates them. The pin goes into main, and a next hop taken from table 42
// describes a path these packets do not take. This one has no gateway: a pin
// copied from it is a "directly connected" host route out of eth9 that drops
// every packet to the server.
func TestRouteParentIgnoresAWrongTableRoute(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	other := candidate(nil, "", "eth9", 0)
	other.Table = 42

	cands := []routeCandidate{other, candidate(nil, "192.0.2.1", "eth0", 10)}

	parent, ok := pickRouteParent(cands, server, nil)
	require.True(t, ok)
	assert.Equal(t, "eth0", parent.Dev)

	_, ok = pickRouteParent([]routeCandidate{other}, server, nil)
	assert.False(t, ok)
}

func TestRouteParentIgnoresNonUnicastAndUnnamedDevices(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()

	blackhole := candidate(nil, "", "eth0", 0)
	blackhole.Type = rtTypeBlackhole
	_, ok := pickRouteParent([]routeCandidate{blackhole}, server, nil)
	assert.False(t, ok, "a blackhole default must never become a pin")

	unnamed := candidate(nil, "192.0.2.1", "", 0)
	_, ok = pickRouteParent([]routeCandidate{unnamed}, server, nil)
	assert.False(t, ok, "a device that cannot be named cannot be checked against ours")
}

func TestRouteParentMatchesFamily(t *testing.T) {
	server := net.ParseIP("2001:db8:1::7")
	v4only := candidate(nil, "192.0.2.1", "eth0", 0)

	_, ok := pickRouteParent([]routeCandidate{v4only}, server, nil)
	assert.False(t, ok)

	v6 := candidate(cidr(t, "::/0"), "fe80::1", "eth0", 0)
	parent, ok := pickRouteParent([]routeCandidate{v4only, v6}, server, nil)
	require.True(t, ok)
	assert.Equal(t, "fe80::1", parent.Gw.String())
}

func TestRouteParentRejectsAPrefixThatDoesNotCover(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	cands := []routeCandidate{candidate(cidr(t, "198.51.100.0/24"), "192.0.2.9", "eth1", 0)}

	_, ok := pickRouteParent(cands, server, nil)
	assert.False(t, ok)
}

// The ledger is read back by a POSIX shell, so its shape is a contract with
// hysteria_pins_sweep rather than an internal detail.

// TestRoutePinLedgerRoundTrip renders two pins and parses them back. A directly
// connected parent gives no gateway, and the field is written as a bare dash so
// that every line has four fields and the shell reads it with one
// "read -r pid dst gw dev".
func TestRoutePinLedgerRoundTrip(t *testing.T) {
	in := []routePin{
		{PID: 1234, Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"},
		{PID: 1234, Dst: "2001:db8::1/128", Gw: "", Dev: "eth0"},
	}
	assert.Equal(t, "1234 203.0.113.7/32 192.0.2.1 eth0", routePinLine(in[0]))
	assert.Equal(t, "1234 2001:db8::1/128 - eth0", routePinLine(in[1]))

	for _, p := range in {
		got, ok := parseRoutePinLine(routePinLine(p))
		require.True(t, ok)
		assert.Equal(t, p, got)
	}
}

// TestRoutePinLedgerRejectsRubbish gives the parser lines that this process does
// not write. /var/run is tmpfs and world-readable, and a parsed line is fed to a
// route deletion, so a line that is not understood in full is refused.
func TestRoutePinLedgerRejectsRubbish(t *testing.T) {
	for _, s := range []string{
		"",
		"1234 203.0.113.7/32 192.0.2.1",
		"1234 203.0.113.7/32 192.0.2.1 eth0 extra",
		"notapid 203.0.113.7/32 192.0.2.1 eth0",
		"0 203.0.113.7/32 192.0.2.1 eth0",
		"-1 203.0.113.7/32 192.0.2.1 eth0",
		"1234 203.0.113.7 192.0.2.1 eth0",
		"1234 203.0.113.7/32 notanip eth0",
		"1234 203.0.113.7/32 192.0.2.1 ../../etc/shadow",
	} {
		_, ok := parseRoutePinLine(s)
		assert.False(t, ok, "accepted %q", s)
	}
}

// TestRoutePinLedgerFileIsRemovedWhenEmpty writes a ledger and then writes no
// pins to it. The shell sweep globs for these files, and an empty one is a file
// that it opens and scans at every teardown although it describes nothing.
func TestRoutePinLedgerFileIsRemovedWhenEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")

	require.NoError(t, writeRoutePins(path, []routePin{
		{PID: 7, Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"},
	}))
	assert.Len(t, readRoutePins(path), 1)

	require.NoError(t, writeRoutePins(path, nil))
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}

// TestRouteHysteriaDeviceSetReadsMetaFiles reads the meta files of two bundles.
// The second bundle has a device that an operator renamed. Its default route is a
// candidate for the pin of the first bundle, and a server pinned inside another
// tunnel fails as a server pinned inside its own tunnel does. A meta file that is
// not a hysteria one adds no device.
func TestRouteHysteriaDeviceSetReadsMetaFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hysteria-wan.meta"),
		[]byte("ifname=hy-wan\nmultilink=1\nslots=3\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hysteria-wan2.meta"),
		[]byte("ifname=tunnelA\nmultilink=0\nslots=1\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "unrelated.meta"),
		[]byte("ifname=eth0\n"), 0o644))

	set, complete := hysteriaDeviceSet(dir)
	assert.True(t, complete)
	assert.Contains(t, set, "hy-wan")
	assert.Contains(t, set, "tunnelA")
	assert.NotContains(t, set, "eth0")
}

func TestRouteHysteriaDeviceSetSaysWhenItIsNotComplete(t *testing.T) {
	dir := t.TempDir()
	set, complete := hysteriaDeviceSet(dir)
	assert.True(t, complete, "a directory with no meta file is a complete answer")
	assert.Empty(t, set)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "hysteria-wan.meta"),
		[]byte("ifname=hy-wan\nnot a key and a value\nifname=\n"), 0o644))
	set, complete = hysteriaDeviceSet(dir)
	assert.True(t, complete, "a line that names no device is read and passed over")
	assert.Len(t, set, 1)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "hysteria-wan2.meta"),
		[]byte(strings.Repeat("x", bufio.MaxScanTokenSize+1)+"\nifname=tunnelA\n"), 0o644))
	set, complete = hysteriaDeviceSet(dir)
	assert.False(t, complete, "a file that cannot be read to its end may hide a device name")
	assert.Contains(t, set, "hy-wan")
	assert.NotContains(t, set, "tunnelA")
}

func TestRoutePinDoesNotChooseATunnelNamedInAMetaFile(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	tunnel := candidate(nil, "198.51.100.129", "tunnelA", 0)
	uplink := candidate(nil, "192.0.2.1", "eth0", 10)

	cases := []struct {
		name    string
		cands   []routeCandidate
		meta    string
		wantDev string
	}{
		{
			name:    "the uplink is the parent although the tunnel has the lower metric",
			cands:   []routeCandidate{tunnel, uplink},
			meta:    "ifname=tunnelA\n",
			wantDev: "eth0",
		},
		{
			name:  "a table with only the tunnel default gives no pin",
			cands: []routeCandidate{tunnel},
			meta:  "ifname=tunnelA\n",
		},
		{
			name:    "a device with the default name needs no meta file",
			cands:   []routeCandidate{candidate(nil, "198.51.100.129", "hy-wan", 0), uplink},
			wantDev: "eth0",
		},
		{
			name:  "a meta file that cannot be read to its end gives no pin",
			cands: []routeCandidate{tunnel, uplink},
			meta:  strings.Repeat("x", bufio.MaxScanTokenSize+1) + "\nifname=tunnelA\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "hysteria-wan-1.pins")
			if tc.meta != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "hysteria-wan.meta"), []byte(tc.meta), 0o644))
			}
			f := &fakeRouteTable{cands: tc.cands}
			f.use(t)

			var r routePinner
			r.pin(path, server)

			if tc.wantDev == "" {
				assert.Empty(t, f.installs, "the server must not be pinned into a tunnel")
				assert.Empty(t, r.mine)
				return
			}
			require.Len(t, f.installs, 1)
			assert.Equal(t, tc.wantDev, f.installs[0].Dev)
		})
	}
}

func TestRouteParentKeepsTheFirstOfTwoEqualRoutes(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	a := candidate(nil, "192.0.2.1", "eth0", 10)
	b := candidate(nil, "198.51.100.1", "eth1", 10)

	for _, cands := range [][]routeCandidate{{a, b}, {b, a}} {
		parent, ok := pickRouteParent(cands, server, nil)
		require.True(t, ok)
		assert.Equal(t, cands[0].Dev, parent.Dev,
			"two routes with the same prefix length and metric keep the first one listed")
	}
}

func TestRoutePinInTableCountsOnlyAPinInTableMain(t *testing.T) {
	dst := cidr(t, "203.0.113.7/32")
	pin := candidate(dst, "192.0.2.1", "eth0", 0)
	pin.Proto = hysteriaRouteProto
	assert.True(t, routePinInTable([]routeCandidate{pin}, dst))

	elsewhere := pin
	elsewhere.Table = 42
	assert.False(t, routePinInTable([]routeCandidate{elsewhere}, dst),
		"a tagged route outside table main does not carry the server's packets")

	operator := candidate(dst, "192.0.2.1", "eth0", 0)
	assert.False(t, routePinInTable([]routeCandidate{operator}, dst),
		"a route under another protocol is not a pin")
	assert.False(t, routePinInTable([]routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}, dst))
}

func TestProcessAliveCountsAProcessItMayNotSignal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signal 0 does not ask this question on Windows")
	}
	assert.True(t, processAlive(1),
		"the first process exists, whether or not this user may signal it")
	assert.True(t, processAlive(os.Getpid()))
	assert.False(t, processAlive(0))
	assert.False(t, processAlive(deadPID(t)))
}

func TestRouteClaimedElsewhereSkipsLinesUnderItsOwnPid(t *testing.T) {
	dir := t.TempDir()
	self := os.Getpid()
	seedPin(t, filepath.Join(dir, "hysteria-wan-1.pins"), self, "203.0.113.7/32")
	seedPin(t, filepath.Join(dir, "hysteria-wan2-1.pins"), self, "203.0.113.7/32")

	claimed, known := routeClaimedElsewhere(dir, "203.0.113.7/32", self)
	assert.True(t, known)
	assert.False(t, claimed, "a line under this pid is not another process that needs the route")

	live, _ := livePID(t)
	seedPin(t, filepath.Join(dir, "hysteria-wan3-1.pins"), live, "198.51.100.9/32")
	claimed, known = routeClaimedElsewhere(dir, "203.0.113.7/32", self)
	assert.True(t, known)
	assert.False(t, claimed, "a live claim on another address is not a claim on this one")

	seedPin(t, filepath.Join(dir, "hysteria-wan3-1.pins"), live, "203.0.113.7/32")
	claimed, known = routeClaimedElsewhere(dir, "203.0.113.7/32", self)
	assert.True(t, known)
	assert.True(t, claimed)
}

func TestRoutePinRenounceKeepsItsOwnRecordOfAnAddressADeadLineAlsoNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Len(t, f.installs, 1)
	own := r.mine["203.0.113.7/32"]

	dead := routePin{PID: deadPID(t), Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"}
	require.NoError(t, writeRoutePins(path, []routePin{own, dead}))

	r.mu.Lock()
	r.renounce([]routePin{dead})
	r.mu.Unlock()

	assert.Empty(t, f.removes, "the route stays, because this process still pins the address")
	assert.Equal(t, own, r.mine["203.0.113.7/32"], "and its own record is not deleted with the dead line")
	pins := readRoutePins(path)
	require.Len(t, pins, 1, "the dead line is gone from the ledger")
	assert.Equal(t, own, pins[0])
}

func TestRoutePinDoesNotTakeOverALedgerItCannotReadToItsEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	orphan := routePin{PID: deadPID(t), Dst: "198.51.100.9/32", Gw: "192.0.2.1", Dev: "eth0"}
	content := strings.Repeat("x", bufio.MaxScanTokenSize+1) + "\n" + routePinLine(orphan) + "\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	assert.False(t, r.adopted)
	assert.Empty(t, f.installs, "nothing is installed while the ledger cannot be read")
	assert.Empty(t, f.removes)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, content, string(raw), "and the file is not rewritten from a part of it")

	r.release()
	raw, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, content, string(raw), "a release with nothing adopted leaves the file as it is")

	var again routePinner
	again.pin(path, net.ParseIP("203.0.113.7").To4())
	require.NoError(t, os.WriteFile(path, []byte(routePinLine(orphan)+"\n"), 0o600))
	again.revalidate()

	assert.True(t, again.adopted, "the next pass reads the ledger again")
	require.Len(t, f.installs, 1)
	require.Len(t, f.removes, 1, "and the dead owner's route is collected then")
	assert.Equal(t, "198.51.100.9/32", f.removes[0].Dst)
}

// TestRoutePinAdoptClaimsItsOwnRecord adopts a ledger that holds one line under
// the pid of this process. Such a line is owned and not swept: it is the line of
// an earlier pin of this process or of a pid that the kernel recycled onto it,
// and in both cases its route is removed on the way out. As a foreign line it is
// carried through every rewrite and nothing removes its route.
//
// The test has a routePinner of its own, so that the package-level one does not
// record the adoption of a scratch ledger.
func TestRoutePinAdoptClaimsItsOwnRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")
	require.NoError(t, writeRoutePins(path, []routePin{
		{PID: os.Getpid(), Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"},
	}))

	var r routePinner
	r.adopt(path)

	require.Len(t, r.mine, 1)
	assert.Empty(t, r.foreign)
	assert.Len(t, readRoutePins(path), 1)
}

func TestRoutePinTargetSkipsAddressesThatCannotBeAServer(t *testing.T) {
	assert.Nil(t, routePinTarget(&net.UDPAddr{IP: net.IPv4zero, Port: 443}))
	assert.Nil(t, routePinTarget(&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}))
	assert.Nil(t, routePinTarget(&net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: 443}))
	assert.Nil(t, routePinTarget(nil))

	got := routePinTarget(&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443})
	require.NotNil(t, got)
	assert.Equal(t, "203.0.113.7/32", hostPrefix(got).String())
}

// TestRoutePinIsInertWithoutTheEnvironmentVariable checks the gate of the whole
// feature, which is the protocol handler asking for it. A client that somebody
// runs from a shell to reach a proxy must not rewrite the routing table.
func TestRoutePinIsInertWithoutTheEnvironmentVariable(t *testing.T) {
	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)
	resetRoutePins(t)
	t.Setenv(pppRouteEnv, "")
	pinServerRoute(&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443})
	assert.False(t, routePins.adopted)
	assert.Empty(t, f.installs)
}

// TestRoutePinIsNotInstalledByConfigAlone calls Config and then pinnedConfig with
// the environment variable set.
//
// Config is shared with "ping", "speedtest" and "share", and none of them has
// anything that runs on the way out: a pin installed from Config is a host route
// owned by a pid that ends a moment later. Config thus installs no pin whatever
// the environment says, and the gate is which function the reconnectable client
// is handed. pinnedConfig, the wrapper that the client command uses, installs
// the pin. The routing table is the fake one on every platform, so the install
// is recorded there and nowhere else.
//
// Every test that touches the package-level pinner starts from resetRoutePins and
// ends in it, so none of them depends on which ran before it.
func TestRoutePinIsNotInstalledByConfigAlone(t *testing.T) {
	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)
	resetRoutePins(t)
	t.Setenv(pppRouteEnv, filepath.Join(t.TempDir(), "hysteria-wan-1.pins"))
	config := &clientConfig{Server: "203.0.113.7:443", Auth: "test"}

	_, err := config.Config()
	require.NoError(t, err)
	assert.False(t, routePins.adopted, "Config alone must never arm the pinner")
	assert.Empty(t, f.installs, "Config alone must never install a route")

	_, err = config.pinnedConfig()
	require.NoError(t, err)
	assert.True(t, routePins.adopted, "pinnedConfig is what carries the address to the pinner")
	require.Len(t, f.installs, 1)
	assert.Equal(t, "203.0.113.7/32", f.installs[0].Dst.String())
}

// The two failure modes below are the ones that cost a working link rather than a
// tidy routing table, so they are tested through the real machinery: zap's own
// Fatal path for one, routePinner.pin against a routing table that can be made to
// move for the other.

// fakeRouteTable stands in for the kernel so the install path can be exercised on
// a machine with no netlink. It records what it was asked to do, which is the
// whole of what these tests assert.
type fakeRouteTable struct {
	cands []routeCandidate
	err   error
	// families is the family of each dump that was asked for, in order. A dump
	// lists only the routes of its family, as the kernel's does.
	families []int
	installs []routePlan
	removes  []routePin
	// installErr, when set, is returned instead of installing. The interesting
	// value is errRouteNotOurs: an operator's own host route to the same server.
	installErr error
	// removeErr, when set, is returned instead of removing, and the route stays in
	// the table. Anything that reaches the caller is a route still installed:
	// ESRCH and ENOENT are folded into success by the platform implementation.
	removeErr error
}

// errNoFakeRouteTable is what the three kernel calls answer in a test that did not
// install a fakeRouteTable.
var errNoFakeRouteTable = errors.New("this test did not install a fake routing table")

// init takes the three kernel calls away from the platform implementation for the
// whole test binary.
//
// On Linux the platform implementation is netlink against the routing table of
// the machine the tests run on, and a test that reached it with enough privilege
// would add or delete a real route. From here on the only way to a routing table
// is fakeRouteTable.use, which restores these refusals when its test ends.
//
// It also gives the test binary a logger. The route pin writes to the package
// logger, which the root command builds before any command runs and which no
// test binary builds.
func init() {
	readRouteParents = func(int) ([]routeCandidate, error) { return nil, errNoFakeRouteTable }
	installRoute = func(routePlan) error { return errNoFakeRouteTable }
	removeRoute = func(routePin) error { return errNoFakeRouteTable }
	logger = zap.NewNop()
}

// dropPins removes every pin from the table and leaves the other routes, which
// is what the kernel does to a pin when its device loses its address and what a
// delete from another process does.
func (f *fakeRouteTable) dropPins() {
	kept := f.cands[:0:0]
	for _, c := range f.cands {
		if c.Proto != hysteriaRouteProto {
			kept = append(kept, c)
		}
	}
	f.cands = kept
}

// use points the three kernel calls at this table for the length of one test.
//
// An install puts the pin among the candidates, in the place of an earlier pin
// for the same destination. The kernel keeps a pin, so the next dump has to show
// it: a pin in the candidate list is the longest prefix match for its own
// address, and the selection rule is tested against that.
func (f *fakeRouteTable) use(t *testing.T) {
	t.Helper()
	parents, install, remove := readRouteParents, installRoute, removeRoute
	t.Cleanup(func() { readRouteParents, installRoute, removeRoute = parents, install, remove })

	readRouteParents = func(family int) ([]routeCandidate, error) {
		f.families = append(f.families, family)
		if f.err != nil {
			return nil, f.err
		}
		listed := make([]routeCandidate, 0, len(f.cands))
		for _, c := range f.cands {
			if c.Family == family {
				listed = append(listed, c)
			}
		}
		return listed, nil
	}
	installRoute = func(p routePlan) error {
		if f.installErr != nil {
			return f.installErr
		}
		f.installs = append(f.installs, p)
		kept := f.cands[:0:0]
		for _, c := range f.cands {
			if c.Proto == hysteriaRouteProto && c.Dst != nil && c.Dst.String() == p.Dst.String() {
				continue
			}
			kept = append(kept, c)
		}
		f.cands = append(kept, routeCandidate{
			Family: routeFamilyOf(p.Dst.IP),
			Dst:    p.Dst,
			Gw:     p.Gw,
			Dev:    p.Dev,
			Table:  rtTableMain,
			Type:   rtTypeUnicast,
			Proto:  hysteriaRouteProto,
		})
		return nil
	}
	removeRoute = func(p routePin) error {
		if f.removeErr != nil {
			return f.removeErr
		}
		f.removes = append(f.removes, p)
		for i := range f.cands {
			if f.cands[i].Proto == hysteriaRouteProto && f.cands[i].Dst != nil &&
				f.cands[i].Dst.String() == p.Dst {
				f.cands = append(f.cands[:i], f.cands[i+1:]...)
				break
			}
		}
		return nil
	}
}

// setDefaultGw moves the WAN's default route to a new next hop, which is what a
// DHCP renew with a different router option does.
func (f *fakeRouteTable) setDefaultGw(gw string) {
	for i := range f.cands {
		if f.cands[i].Dst == nil {
			f.cands[i].Gw = net.ParseIP(gw)
		}
	}
}

// TestRouteParentIgnoresOurOwnPin lists the pin of an earlier pass beside the
// default it was copied from. The pin is in the table and is the longest prefix
// there is for its address. As its own parent it makes every revalidation agree
// with itself, so a gateway that moved is not noticed and the server stays behind
// a next hop that is gone. A table that holds only pins gives no parent: a pin is
// not carried forward from a table that has no underlay route.
func TestRouteParentIgnoresOurOwnPin(t *testing.T) {
	server := net.ParseIP("203.0.113.7").To4()
	pin := candidate(cidr(t, "203.0.113.7/32"), "192.0.2.1", "eth0", 0)
	pin.Proto = hysteriaRouteProto
	cands := []routeCandidate{pin, candidate(nil, "192.0.2.254", "eth0", 10)}

	parent, ok := pickRouteParent(cands, server, nil)
	require.True(t, ok)
	assert.Equal(t, "192.0.2.254", parent.Gw.String(), "the underlay's default, not our copy of it")

	_, ok = pickRouteParent([]routeCandidate{pin}, server, nil)
	assert.False(t, ok)
}

// TestRoutePinStale compares one recorded pin against the parents that make it
// stale and the parents that do not, in this order after the unchanged parent:
//
// A DHCP renew that gives a different router option on the same device. The
// kernel does not change the /32 when that occurs.
//
// A failover that moves the default to the other uplink.
//
// A parent that is directly connected, against a pin that has a gateway and then
// against a pin that has none; only the first of the two is stale.
//
// The route gone from the table, which is what the kernel does to a route whose
// preferred source address is removed from the router. The parent is unchanged
// and the pin has to be installed again.
func TestRoutePinStale(t *testing.T) {
	parent := candidate(nil, "192.0.2.1", "eth0", 0)
	prev := routePin{PID: os.Getpid(), Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"}

	assert.False(t, routePinStale(prev, parent, true))
	assert.True(t, routePinStale(prev, candidate(nil, "192.0.2.254", "eth0", 0), true))
	assert.True(t, routePinStale(prev, candidate(nil, "192.0.2.1", "eth1", 0), true))
	assert.True(t, routePinStale(prev, candidate(nil, "", "eth0", 0), true))
	assert.False(t, routePinStale(routePin{Dst: prev.Dst, Dev: "eth0"}, candidate(nil, "", "eth0", 0), true))
	assert.True(t, routePinStale(prev, parent, false))
}

// TestRoutePinRevalidatesOnReconnect pins one address three times, as three
// connects of one link do.
//
// The second pass finds nothing moved. The reconnectable client runs the config
// function at every reconnect, and a route that is already right is not added
// again: that is one netlink call for each reconnect with no effect.
//
// The third pass comes after the WAN's default moved to a new next hop on the
// same device, which is an ordinary DHCP renew. The pin is installed again with
// the new next hop. A pin that stays on the old gateway is a black hole for the
// server, and the link comes back only when pppd reaches its LCP echo failure
// limit and the interface is torn down.
//
// The ledger is what the sweep and the status page read, so it carries the new
// next hop and not the one recorded first.
//
// No route is removed in any pass. A pin whose parent moved is replaced in place,
// because between a remove and an add the server has no host route and the
// tunnel's own default is the best match for it.
func TestRoutePinRevalidatesOnReconnect(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")
	server := net.ParseIP("203.0.113.7").To4()

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	var r routePinner
	r.pin(path, server)
	require.Len(t, f.installs, 1)
	assert.Equal(t, "192.0.2.1", f.installs[0].Gw.String())
	require.Contains(t, r.mine, "203.0.113.7/32")
	assert.Equal(t, "192.0.2.1", r.mine["203.0.113.7/32"].Gw)

	r.pin(path, server)
	assert.Len(t, f.installs, 1, "an unchanged parent must not be reinstalled")

	f.setDefaultGw("192.0.2.254")
	r.pin(path, server)
	require.Len(t, f.installs, 2, "a parent that moved must be pinned again")
	assert.Equal(t, "192.0.2.254", f.installs[1].Gw.String())
	assert.Equal(t, "192.0.2.254", r.mine["203.0.113.7/32"].Gw)

	pins := readRoutePins(path)
	require.Len(t, pins, 1)
	assert.Equal(t, "192.0.2.254", pins[0].Gw)
	assert.Equal(t, os.Getpid(), pins[0].PID)

	assert.Empty(t, f.removes)
}

// TestRoutePinReinstallsAPinTheKernelDropped takes the pin out of the table and
// leaves the parent as it is. The kernel deletes a route whose preferred source
// address is removed from the router, so a renewed lease that keeps the gateway
// and changes the router's own address takes the pin with it. The parent is
// unchanged, and only the look at the table finds that the pin is gone.
func TestRoutePinReinstallsAPinTheKernelDropped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")
	server := net.ParseIP("203.0.113.7").To4()

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	var r routePinner
	r.pin(path, server)
	require.Len(t, f.installs, 1)

	f.cands = f.cands[:1]
	r.pin(path, server)
	assert.Len(t, f.installs, 2, "a pin the kernel dropped must be installed again")
}

// TestRoutePinLeavesALivePinAloneWhenTheTableGoesAway runs one pass against an
// empty table and one against a table that cannot be read. A WAN that is down
// for a moment gives no candidate, and a table that cannot be read gives none
// either. A pin removed then hands the server's packets to the tunnel's default
// route, which is the loop, so the pin stays and the ledger still describes it.
func TestRoutePinLeavesALivePinAloneWhenTheTableGoesAway(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")
	server := net.ParseIP("203.0.113.7").To4()

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	var r routePinner
	r.pin(path, server)
	require.Len(t, f.installs, 1)

	f.cands = nil
	r.pin(path, server)
	f.err = errors.New("netlink is not answering")
	r.pin(path, server)

	assert.Empty(t, f.removes)
	assert.Len(t, r.mine, 1)
	assert.Len(t, readRoutePins(path), 1)
}

// resetRoutePins puts the package-level pinner back to the state a new process
// has it in, at the call and again when the test ends.
//
// Both, so that a test neither inherits what an earlier one left armed nor leaves
// anything for a later one, whatever order they run in.
//
// The reset is field by field: the struct carries a mutex, and a copy of one is
// what go vet exists to catch.
func resetRoutePins(t *testing.T) {
	t.Helper()
	reset := func() {
		routePins.mu.Lock()
		defer routePins.mu.Unlock()
		routePins.path = ""
		routePins.adopted = false
		routePins.released = false
		routePins.mine = nil
		routePins.foreign = nil
		routePins.last = nil
		routePins.reportedDst = ""
		routePins.reported = routePinNotTried
	}
	reset()
	t.Cleanup(reset)
}

// TestRouteFatalHookDropsTheLedger takes a real zap logger through a real
// logger.Fatal, because the property under test is that zap's fatal path reaches
// the hook. A direct call of the hook shows only that the hook works when
// something calls it.
//
// The pinner is the package-level one, because that is the one the hook uses: the
// hook takes no argument, so it cannot be given a scratch pinner.
//
// The message is written before the routes go, so an operator who reads the log
// sees why the process ended.
func TestRouteFatalHookDropsTheLedger(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")
	require.NoError(t, writeRoutePins(path, []routePin{
		{PID: os.Getpid(), Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"},
	}))

	f := &fakeRouteTable{}
	f.use(t)

	resetRoutePins(t)
	routePins.adopt(path)
	require.Len(t, routePins.mine, 1)
	require.Empty(t, f.removes, "our own pid's line is owned, not swept on the way in")

	obs, logs := observer.New(zapcore.DebugLevel)
	saved := logger
	t.Cleanup(func() { logger = saved })
	logger = zap.New(obs, zap.WithFatalHook(releaseRoutesThenExit{then: zapcore.WriteThenPanic}))

	assert.Panics(t, func() { logger.Fatal("failed to start mimic") })

	require.Equal(t, 1, logs.Len())
	assert.Equal(t, "failed to start mimic", logs.All()[0].Message)

	require.Len(t, f.removes, 1)
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)
	assert.Empty(t, routePins.mine)
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err), "the fatal hook must leave no ledger behind")
}

// The hook is only worth anything if it is attached, and it is attached in exactly
// one place: initLogger. So the logger under test is the one initLogger builds,
// taken through a real Fatal, with only the exit at the end of the hook swapped
// for a panic so that the test binary is still there to look at the result. An
// edit to initLogger that drops the option leaves Fatal ending in zap's own
// os.Exit, and the run fails there.
func TestRouteFatalOptionIsWhatTheLoggerIsBuiltWith(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")
	require.NoError(t, writeRoutePins(path, []routePin{
		{PID: os.Getpid(), Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"},
	}))

	f := &fakeRouteTable{}
	f.use(t)
	resetRoutePins(t)
	routePins.adopt(path)
	require.Len(t, routePins.mine, 1)

	savedLogger, savedLevel, savedFormat, savedExit := logger, logLevel, logFormat, routeFatalExit
	t.Cleanup(func() {
		logger, logLevel, logFormat, routeFatalExit = savedLogger, savedLevel, savedFormat, savedExit
	})
	logLevel, logFormat = "info", "console"
	routeFatalExit = zapcore.WriteThenPanic
	initLogger()
	require.NotNil(t, logger)

	assert.Panics(t, func() { logger.Fatal("failed to start mimic") })

	require.Len(t, f.removes, 1, "the logger initLogger builds must release the pins on Fatal")
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}

// Two clients dialling one address is not a misconfiguration to be designed out.
// The same host listed twice gives two slots the same server; two interfaces can
// point at one concentrator; and two names that resolve to one address -- a
// round-robin A record, an anycast front end -- need nothing to be wrong at all,
// because the pin is by the address that was resolved. Every test below is a way
// the two of them can take each other's route away.

// livePID starts a process that outlives the test unless it is stopped, and hands
// back its pid with the function that ends it.
//
// The pid is that of a real process, because what is under test is a claim scan
// that asks the kernel whether a pid is alive -- with the same signal-0 question
// hysteria_pins_sweep asks through "kill -0" -- and a test with that check
// stubbed out proves nothing about the thing that decides.
func livePID(t *testing.T) (int, func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the claim scan asks with signal 0, which Windows does not have")
	}
	c := exec.Command("sleep", "600")
	require.NoError(t, c.Start())

	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = c.Process.Kill()
		_, _ = c.Process.Wait()
	}
	t.Cleanup(stop)
	return c.Process.Pid, stop
}

// deadPID is the pid of a process that has run and been reaped, so that nothing
// on the machine can answer for it.
func deadPID(t *testing.T) int {
	t.Helper()
	pid, stop := livePID(t)
	stop()
	return pid
}

// seedPin writes one ledger, in the shape a client of that pid would have left.
func seedPin(t *testing.T, path string, pid int, dst string) {
	t.Helper()
	require.NoError(t, writeRoutePins(path, []routePin{
		{PID: pid, Dst: dst, Gw: "192.0.2.1", Dev: "eth0"},
	}))
}

// TestRoutePinLeavesARouteAnotherLiveLinkStillNeeds releases a pin for an address
// that slot 2 also dials and carries traffic over. The two links share one route:
// the client that pins first installs it, the other one gets EEXIST, finds the
// route protocol of this package on the incumbent and replaces it, so both
// ledgers name the /32 and both are correct.
//
// The release leaves the route in the table. The ledger of slot 2 claims it and
// the pid there is alive, so no sweep applies to it, and without the route the
// QUIC packets of slot 2 to its own server go into the tunnel that slot 2
// carries.
//
// The claim of this process goes although the route stays. This process is
// finished with the route, and a line that names a pid that is about to end
// tells the sweep that there is something to collect.
func TestRoutePinLeavesARouteAnotherLiveLinkStillNeeds(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "hysteria-wan-1.pins")
	theirs := filepath.Join(dir, "hysteria-wan-2.pins")
	server := net.ParseIP("203.0.113.7").To4()

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	live, _ := livePID(t)
	seedPin(t, theirs, live, "203.0.113.7/32")

	var r routePinner
	r.pin(mine, server)
	require.Len(t, f.installs, 1)

	r.release()

	assert.Empty(t, f.removes, "a route another live link still claims must stay")
	_, err := os.Stat(mine)
	assert.True(t, os.IsNotExist(err), "our own claim is still given up")
	assert.Len(t, readRoutePins(theirs), 1, "and the live link's ledger is untouched")
}

// TestRoutePinRemovesTheRouteWhenTheLastLiveClaimGoes is the other half of the
// invariant: a route goes when no live process claims it.
//
// The client of slot 2 is killed with the pppd whose pty child it is, so it
// removes nothing and its ledger line stays after it. A route that no live
// process claims is the stale next hop that the header of hysteria_pins_sweep
// warns about: correct until the WAN's gateway changes, and after that a black
// hole for the one address the tunnel cannot come up without.
func TestRoutePinRemovesTheRouteWhenTheLastLiveClaimGoes(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "hysteria-wan-1.pins")
	theirs := filepath.Join(dir, "hysteria-wan-2.pins")
	server := net.ParseIP("203.0.113.7").To4()

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	live, stop := livePID(t)
	seedPin(t, theirs, live, "203.0.113.7/32")

	var r routePinner
	r.pin(mine, server)
	require.Len(t, f.installs, 1)

	stop()
	r.release()

	require.Len(t, f.removes, 1, "the last live claim going means the route goes")
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)
}

// TestRoutePinAdoptRemovesADeadGenerationsPin adopts the ledger that an ifdown
// leaves: the previous client of the slot was killed with its pppd, and its route
// stayed in the table. This file is the only record on the router that the route
// is there.
func TestRoutePinAdoptRemovesADeadGenerationsPin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")

	f := &fakeRouteTable{}
	f.use(t)

	seedPin(t, path, deadPID(t), "203.0.113.7/32")

	var r routePinner
	r.adopt(path)

	require.Len(t, f.removes, 1, "a dead owner's route is still collected")
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}

// TestRoutePinRespectsAnotherInterfacesClaim puts the live claim in the ledger of
// a second hysteria interface. That ledger is a different file: two bundles that
// point at one concentrator share only the address, and a scan of one slot or of
// one interface does not find the claim.
//
// The ledger of this slot holds a line for the same address from the slot's
// previous generation, which was killed. Neither the adoption of that line nor
// the exit of this process removes the route.
func TestRoutePinRespectsAnotherInterfacesClaim(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "hysteria-wan-1.pins")
	theirs := filepath.Join(dir, "hysteria-wan2-1.pins")
	server := net.ParseIP("203.0.113.7").To4()

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	live, _ := livePID(t)
	seedPin(t, theirs, live, "203.0.113.7/32")
	seedPin(t, mine, deadPID(t), "203.0.113.7/32")

	var r routePinner
	r.pin(mine, server)
	assert.Empty(t, f.removes, "adopting a dead line must not take out the other interface's route")

	r.release()
	assert.Empty(t, f.removes, "and neither must this process's own exit")
	assert.Len(t, readRoutePins(theirs), 1, "the other interface's ledger is never rewritten")
}

// TestRoutePinKeepsAnAddressThisLinkStoppedDialling reconnects a link whose name
// resolves to the other address of a round-robin. The link gives up its first
// pin, and slot 2 still dials the first address, so the route to it stays.
//
// The same two passes with no other link on the first address remove its route.
// That shows the first result to be the answer of the claim check and not a
// pinner that removes nothing.
func TestRoutePinKeepsAnAddressThisLinkStoppedDialling(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "hysteria-wan-1.pins")
	theirs := filepath.Join(dir, "hysteria-wan-2.pins")
	first := net.ParseIP("203.0.113.7").To4()
	second := net.ParseIP("198.51.100.9").To4()

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	live, _ := livePID(t)
	seedPin(t, theirs, live, "203.0.113.7/32")

	var r routePinner
	r.pin(mine, first)
	r.pin(mine, second)

	assert.Empty(t, f.removes, "an address this link stopped dialling may be one another link still dials")
	assert.Contains(t, r.mine, "198.51.100.9/32")
	assert.NotContains(t, r.mine, "203.0.113.7/32")
	pins := readRoutePins(mine)
	require.Len(t, pins, 1, "the ledger records one address at a time whatever the routing table holds")
	assert.Equal(t, "198.51.100.9/32", pins[0].Dst)

	alone := t.TempDir()
	g := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	g.use(t)
	var r2 routePinner
	r2.pin(filepath.Join(alone, "hysteria-wan-1.pins"), first)
	r2.pin(filepath.Join(alone, "hysteria-wan-1.pins"), second)
	require.Len(t, g.removes, 1)
	assert.Equal(t, "203.0.113.7/32", g.removes[0].Dst)
}

// TestRoutePinKeepsARouteItCannotAskAbout releases a pin while another ledger in
// the directory cannot be read to its end. One line longer than the scanner's
// buffer is the form of that which a test can make; a file that does not open
// ends in the same place. Such a ledger may hold the claim that is asked about,
// so "I could not look" must not come out as "nobody does".
//
// The route stays and its line goes back into the ledger. A route in the table
// that no file on the router names is one that nothing, the sweep included, can
// find again. A record whose owner is about to end is what the sweep resolves,
// and the sweep asks the same question over the same files.
func TestRoutePinKeepsARouteItCannotAskAbout(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "hysteria-wan-1.pins")
	server := net.ParseIP("203.0.113.7").To4()

	require.NoError(t, os.WriteFile(filepath.Join(dir, "hysteria-wan2-1.pins"),
		[]byte(strings.Repeat("x", bufio.MaxScanTokenSize+1)), 0o600))

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	var r routePinner
	r.pin(mine, server)
	require.Len(t, f.installs, 1)
	r.release()

	assert.Empty(t, f.removes, "an unanswerable claim scan must not remove the route")
	pins := readRoutePins(mine)
	require.Len(t, pins, 1, "the claim is handed to the sweep rather than dropped")
	assert.Equal(t, os.Getpid(), pins[0].PID)
	assert.Equal(t, "203.0.113.7/32", pins[0].Dst)
}

// TestRoutePinAdoptsARouteItCannotAskAboutUnderItsOwnPid adopts the line of this
// slot's previous generation, which was killed with its route in the table and
// its line in the ledger, while another ledger cannot be read to its end. The
// route is still correct, so the pass has nothing to install and ends on the
// record it inherited.
//
// The line that is kept is under the pid of this process and not under the dead
// one. Under the dead pid the ledger claims, for a process that does not exist, a
// route that this process relies on, and the first sweep that looks removes it
// while the link carries traffic over it.
func TestRoutePinAdoptsARouteItCannotAskAboutUnderItsOwnPid(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "hysteria-wan-1.pins")
	server := net.ParseIP("203.0.113.7").To4()

	require.NoError(t, os.WriteFile(filepath.Join(dir, "hysteria-wan2-1.pins"),
		[]byte(strings.Repeat("x", bufio.MaxScanTokenSize+1)), 0o600))
	seedPin(t, mine, deadPID(t), "203.0.113.7/32")
	inherited := candidate(cidr(t, "203.0.113.7/32"), "192.0.2.1", "eth0", 0)
	inherited.Proto = hysteriaRouteProto

	f := &fakeRouteTable{cands: []routeCandidate{
		candidate(nil, "192.0.2.1", "eth0", 0),
		inherited,
	}}
	f.use(t)

	var r routePinner
	r.pin(mine, server)
	assert.Empty(t, f.removes, "the scan could not answer, so the route stays")
	assert.Empty(t, f.installs, "and it is still the right route, so there is nothing to install")

	pins := readRoutePins(mine)
	require.Len(t, pins, 1)
	assert.Equal(t, os.Getpid(), pins[0].PID,
		"an inherited claim has to name the process that inherited it")
	assert.Equal(t, "203.0.113.7/32", pins[0].Dst)
}

// A removal the kernel refuses must leave the ledger line behind.
//
// renounce flushes the ledger before it scans, so by the time removeRoute runs
// this process's line is already gone from the file. If the removal then fails
// and nothing puts the line back, the route is still in the table with no record
// naming it -- and hysteria_pins_sweep finds its work by reading exactly these
// files, so a route with no line is one nothing on the router can ever collect.
// It sits there pointing at a next hop that will eventually be wrong, which is
// the black hole the whole ledger exists to prevent.
//
// ESRCH and ENOENT are folded into success by the platform implementation, so
// anything that reaches this path really is a route still in the table.
//
// A second pinner, whose removal succeeds, ends with an empty ledger, so the
// first assertion is about the failure and not about a release that removes
// nothing.
func TestRoutePinKeepsTheLedgerWhenRemovalFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hysteria-wan-1.pins")

	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Len(t, f.installs, 1, "the pin should have been installed")

	f.removeErr = errors.New("kernel said no")
	r.release()

	pins := readRoutePins(path)
	require.Len(t, pins, 1,
		"the route is still in the table, so the ledger must still name it for the sweep")
	assert.Equal(t, "203.0.113.7/32", pins[0].Dst)
	assert.Equal(t, os.Getpid(), pins[0].PID,
		"recorded under this process, which is what makes the line true and sweepable")

	path2 := filepath.Join(dir, "hysteria-wan-2.pins")
	f2 := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
	f2.use(t)
	var r2 routePinner
	r2.pin(path2, net.ParseIP("198.51.100.9").To4())
	r2.release()
	assert.Empty(t, readRoutePins(path2), "a successful removal drops the line")
}
