package cmd

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
)

// underlay is a routing table with one IPv4 default and one IPv6 default, both out
// of the same device, which is what a dual-stack uplink gives a router.
func underlay(t *testing.T) *fakeRouteTable {
	t.Helper()
	f := &fakeRouteTable{cands: []routeCandidate{
		candidate(nil, "192.0.2.1", "eth0", 0),
		candidate(cidr(t, "::/0"), "fe80::1", "eth0", 0),
	}}
	f.use(t)
	return f
}

// ledgerGone reports whether the ledger file has been removed.
func ledgerGone(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	return os.IsNotExist(err)
}

func TestRoutePinTargetTakesAPortHoppingAddress(t *testing.T) {
	got := routePinTarget(&udphop.UDPHopAddr{
		IP:      net.ParseIP("203.0.113.7"),
		Ports:   []uint16{443, 444, 445},
		PortStr: "443-445",
	})
	require.NotNil(t, got)
	assert.Equal(t, "203.0.113.7/32", hostPrefix(got).String())

	assert.Nil(t, routePinTarget(&udphop.UDPHopAddr{IP: net.IPv4zero, Ports: []uint16{443}, PortStr: "443"}))
	assert.Nil(t, routePinTarget(&udphop.UDPHopAddr{Ports: []uint16{443}, PortStr: "443"}))
}

func TestRouteHostPrefix(t *testing.T) {
	v4 := hostPrefix(net.ParseIP("203.0.113.7"))
	assert.Equal(t, "203.0.113.7/32", v4.String())
	assert.Len(t, v4.IP, net.IPv4len)

	v6 := hostPrefix(net.ParseIP("2001:db8:1::7"))
	assert.Equal(t, "2001:db8:1::7/128", v6.String())
	assert.Len(t, v6.IP, net.IPv6len)

	mapped := net.ParseIP("::ffff:203.0.113.7")
	assert.Equal(t, routeFamilyV4, routeFamilyOf(mapped))
	assert.Equal(t, "203.0.113.7/32", hostPrefix(mapped).String())
	assert.Equal(t, routeFamilyV6, routeFamilyOf(net.ParseIP("2001:db8:1::7")))
}

func TestRoutePinInstallsAnIPv6HostRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("2001:db8:1::7"))

	assert.Equal(t, []int{routeFamilyV6}, f.families, "the table is read for the family of the server")
	require.Len(t, f.installs, 1)
	assert.Equal(t, "2001:db8:1::7/128", f.installs[0].Dst.String())
	assert.Equal(t, "fe80::1", f.installs[0].Gw.String())
	assert.Equal(t, "eth0", f.installs[0].Dev)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(os.Getpid())+" 2001:db8:1::7/128 fe80::1 eth0\n", string(raw))
}

func TestRoutePinMovesFromOneFamilyToTheOther(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.pin(path, net.ParseIP("2001:db8:1::7"))

	assert.Equal(t, []int{routeFamilyV4, routeFamilyV6}, f.families,
		"each address is looked up in the table of its own family")
	require.Len(t, f.installs, 2)
	assert.Equal(t, "192.0.2.1", f.installs[0].Gw.String())
	assert.Equal(t, "fe80::1", f.installs[1].Gw.String())
	require.Len(t, f.removes, 1, "the address of the other family is no longer dialled")
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)

	pins := readRoutePins(path)
	require.Len(t, pins, 1)
	assert.Equal(t, "2001:db8:1::7/128", pins[0].Dst)
	assert.Contains(t, r.mine, "2001:db8:1::7/128")
	assert.NotContains(t, r.mine, "203.0.113.7/32")
}

func TestRoutePinCopiesTheParentsSourceDeviceAndLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	parent := candidate(nil, "192.0.2.1", "eth0", 0)
	parent.Src = net.ParseIP("192.0.2.50")
	parent.LinkIndex = 7
	f := &fakeRouteTable{cands: []routeCandidate{parent}}
	f.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	require.Len(t, f.installs, 1)
	plan := f.installs[0]
	assert.Equal(t, "203.0.113.7/32", plan.Dst.String())
	assert.Equal(t, "192.0.2.1", plan.Gw.String())
	assert.Equal(t, "192.0.2.50", plan.Src.String())
	assert.Equal(t, "eth0", plan.Dev)
	assert.Equal(t, 7, plan.LinkIndex)
	assert.False(t, plan.OnLink)
}

func TestRoutePinCopiesTheParentsOnLinkFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	parent := candidate(nil, "198.51.100.1", "eth0", 0)
	parent.OnLink = true
	f := &fakeRouteTable{cands: []routeCandidate{parent}}
	f.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	require.Len(t, f.installs, 1)
	assert.True(t, f.installs[0].OnLink,
		"a gateway that no connected prefix covers is only accepted with the flag")
}

func TestRoutePinOnADirectlyConnectedParentHasNoGateway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	connected := candidate(cidr(t, "203.0.113.0/24"), "", "eth1", 0)
	connected.LinkIndex = 3
	f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0), connected}}
	f.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	require.Len(t, f.installs, 1)
	assert.Nil(t, f.installs[0].Gw)
	assert.Equal(t, "eth1", f.installs[0].Dev)
	assert.Equal(t, 3, f.installs[0].LinkIndex)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(os.Getpid())+" 203.0.113.7/32 - eth1\n", string(raw))
}

func TestRoutePinLedgerIsPrivateToItsOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a file mode on Windows does not say who may read the file")
	}
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.True(t, ledgerGone(t, path+".tmp"), "the temporary file is renamed, not left beside the ledger")
}

func TestRoutePinLeavesAnOperatorsRouteAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)
	f.installErr = errRouteNotOurs

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	assert.Empty(t, f.installs)
	assert.Empty(t, f.removes, "a route this package did not install is never removed")
	assert.Empty(t, r.mine, "and never claimed")
	assert.True(t, ledgerGone(t, path), "so no ledger line names it")

	r.release()
	assert.Empty(t, f.removes, "and the exit does not remove it either")
}

func TestRoutePinClaimsNothingWhenTheInstallFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)
	f.installErr = errors.New("the kernel refused the route")

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	assert.Empty(t, f.installs)
	assert.Empty(t, f.removes)
	assert.Empty(t, r.mine)
	assert.True(t, ledgerGone(t, path))
}

func TestRoutePinGivesUpTheEarlierAddressWhenTheNewOneGetsNoPin(t *testing.T) {
	first := net.ParseIP("203.0.113.7").To4()
	second := net.ParseIP("198.51.100.9").To4()

	cases := []struct {
		name    string
		next    net.IP
		prepare func(f *fakeRouteTable)
	}{
		{
			name:    "nothing in main reaches the new address outside the tunnel",
			next:    net.ParseIP("2001:db8:1::7"),
			prepare: func(*fakeRouteTable) {},
		},
		{
			name:    "the new address has a route this package did not install",
			next:    second,
			prepare: func(f *fakeRouteTable) { f.installErr = errRouteNotOurs },
		},
		{
			name:    "the kernel refuses the route to the new address",
			next:    second,
			prepare: func(f *fakeRouteTable) { f.installErr = errors.New("the kernel refused the route") },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
			f := &fakeRouteTable{cands: []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}}
			f.use(t)

			var r routePinner
			r.pin(path, first)
			require.Len(t, f.installs, 1)

			tc.prepare(f)
			r.pin(path, tc.next)

			require.Len(t, f.removes, 1, "the link no longer dials the first address")
			assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)
			assert.Empty(t, r.mine)
			assert.True(t, ledgerGone(t, path), "and the ledger no longer reports it as pinned")
		})
	}
}

func TestRoutePinKeepsTheEarlierAddressWhenTheTableCannotBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Len(t, f.installs, 1)

	f.err = errors.New("netlink is not answering")
	r.pin(path, net.ParseIP("198.51.100.9").To4())

	assert.Empty(t, f.removes)
	assert.Contains(t, r.mine, "203.0.113.7/32")
	assert.Len(t, readRoutePins(path), 1)
}

func TestRoutePinCarriesAnotherLiveProcessesLineInItsOwnLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	live, _ := livePID(t)
	seedPin(t, path, live, "198.51.100.9/32")

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())

	pins := readRoutePins(path)
	require.Len(t, pins, 2, "the other process's line is carried through the rewrite")
	assert.Equal(t, routePin{PID: live, Dst: "198.51.100.9/32", Gw: "192.0.2.1", Dev: "eth0"}, pins[0])
	assert.Equal(t, os.Getpid(), pins[1].PID)

	r.release()

	require.Len(t, f.removes, 1)
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst, "only this process's own route goes")
	pins = readRoutePins(path)
	require.Len(t, pins, 1, "and the other process's line outlives this one's exit")
	assert.Equal(t, live, pins[0].PID)
}

func TestRoutePinReleaseKeepsALineWrittenAfterItAdopted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	mine := readRoutePins(path)
	require.Len(t, mine, 1)

	live, _ := livePID(t)
	later := routePin{PID: live, Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"}
	require.NoError(t, writeRoutePins(path, []routePin{mine[0], later}))

	r.release()

	assert.Empty(t, f.removes, "the later process still claims the route, so it stays")
	pins := readRoutePins(path)
	require.Len(t, pins, 1, "and its line is still in the ledger")
	assert.Equal(t, later, pins[0])
}

func TestRoutePinReleaseLeavesADeadOwnersLineForTheSweep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	mine := readRoutePins(path)
	require.Len(t, mine, 1)

	orphan := routePin{PID: deadPID(t), Dst: "198.51.100.9/32", Gw: "192.0.2.1", Dev: "eth0"}
	require.NoError(t, writeRoutePins(path, []routePin{mine[0], orphan}))

	r.release()

	require.Len(t, f.removes, 1)
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)
	pins := readRoutePins(path)
	require.Len(t, pins, 1, "a route nobody has collected keeps the only record that names it")
	assert.Equal(t, orphan, pins[0])
}

func TestRoutePinReleaseIsSafeToRepeat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.release()
	r.release()

	require.Len(t, f.removes, 1, "the second release has nothing left to remove")
	assert.True(t, ledgerGone(t, path))
}

func TestRoutePinReleaseOnAPinnerThatNeverPinned(t *testing.T) {
	f := underlay(t)

	var r routePinner
	r.release()

	assert.Empty(t, f.removes)
	assert.False(t, r.adopted)
}

func TestRoutePinInstallsNothingAfterRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.release()
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.pin(path, net.ParseIP("198.51.100.9").To4())

	assert.Len(t, f.installs, 1, "a reconnect that runs after the release must not pin again")
	assert.Empty(t, r.mine)
	assert.True(t, ledgerGone(t, path))

	var early routePinner
	early.release()
	early.pin(path, net.ParseIP("203.0.113.7").To4())
	assert.Len(t, f.installs, 1, "and neither must a first pin that arrives after it")
	assert.False(t, early.adopted)
}

func TestRoutePinReleaseWithNothingToGiveUpLeavesTheLedgerAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.release()
	require.Len(t, f.removes, 1)
	require.True(t, ledgerGone(t, path))

	later := routePin{PID: os.Getpid(), Dst: "198.51.100.9/32", Gw: "192.0.2.1", Dev: "eth0"}
	require.NoError(t, writeRoutePins(path, []routePin{later}))

	r.release()

	pins := readRoutePins(path)
	require.Len(t, pins, 1, "a release that holds no pin must not rewrite the ledger")
	assert.Equal(t, later, pins[0])
	assert.Len(t, f.removes, 1)
}

func TestRoutePinRevalidateInstallsAPinThatWasRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Len(t, f.installs, 1)

	f.dropPins()
	r.revalidate()

	require.Len(t, f.installs, 2, "a pin that is gone under a live session is installed again")
	assert.Equal(t, "203.0.113.7/32", f.installs[1].Dst.String())
	assert.Equal(t, "192.0.2.1", f.installs[1].Gw.String())
	assert.Empty(t, f.removes)
	pins := readRoutePins(path)
	require.Len(t, pins, 1)
	assert.Equal(t, "203.0.113.7/32", pins[0].Dst)
}

func TestRoutePinRevalidateFollowsAParentThatMoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Len(t, f.installs, 1)

	for i := range f.cands {
		if f.cands[i].Dst == nil {
			f.cands[i].Gw = net.ParseIP("192.0.2.254")
			f.cands[i].Dev = "eth1"
		}
	}
	r.revalidate()

	require.Len(t, f.installs, 2, "a parent that moved takes the pin with it")
	assert.Equal(t, "192.0.2.254", f.installs[1].Gw.String())
	assert.Equal(t, "eth1", f.installs[1].Dev)
	assert.Empty(t, f.removes, "the pin is replaced in place, with no moment without a route")
	pins := readRoutePins(path)
	require.Len(t, pins, 1)
	assert.Equal(t, routePin{PID: os.Getpid(), Dst: "203.0.113.7/32", Gw: "192.0.2.254", Dev: "eth1"}, pins[0])
}

func TestRoutePinRevalidateWritesNothingWhenNothingChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Len(t, f.installs, 1)
	require.NoError(t, os.Remove(path))

	r.revalidate()
	r.revalidate()

	assert.Equal(t, []int{routeFamilyV4, routeFamilyV4, routeFamilyV4}, f.families,
		"each revalidation reads the table one time")
	assert.Len(t, f.installs, 1, "a pin that is present with the same parent is not installed again")
	assert.Empty(t, f.removes)
	assert.True(t, ledgerGone(t, path), "and the ledger is not written")
}

func TestRoutePinRevalidateDoesNothingAfterRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.release()
	require.Len(t, f.removes, 1)
	reads := len(f.families)

	r.revalidate()

	assert.Len(t, f.families, reads, "the table is not read after the release")
	assert.Len(t, f.installs, 1, "and the pin is not put back behind it")
	assert.True(t, ledgerGone(t, path))
}

func TestRoutePinRevalidateDoesNothingBeforeTheFirstPin(t *testing.T) {
	f := underlay(t)

	var r routePinner
	r.revalidate()

	assert.Empty(t, f.families)
	assert.Empty(t, f.installs)
	assert.False(t, r.adopted)
}

func TestRoutePinRevalidatePinsAnAddressThatHadNoParentWhenItWasDialled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := &fakeRouteTable{}
	f.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Empty(t, f.installs)

	f.cands = []routeCandidate{candidate(nil, "192.0.2.1", "eth0", 0)}
	r.revalidate()

	require.Len(t, f.installs, 1, "the address is remembered although it got no pin")
	assert.Equal(t, "203.0.113.7/32", f.installs[0].Dst.String())
}

func TestRoutePinRevalidateChecksTheAddressLastDialled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.pin(path, net.ParseIP("2001:db8:1::7"))
	require.Len(t, f.installs, 2)

	f.dropPins()
	r.revalidate()

	require.Len(t, f.installs, 3)
	assert.Equal(t, "2001:db8:1::7/128", f.installs[2].Dst.String())
	assert.Len(t, r.mine, 1)
}

func TestRoutePinReportsAConditionThatLastsOneTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)
	f.installErr = errRouteNotOurs

	obs, logs := observer.New(zapcore.DebugLevel)
	saved := logger
	t.Cleanup(func() { logger = saved })
	logger = zap.New(obs)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	r.revalidate()
	r.revalidate()
	assert.Equal(t, 1, logs.Len(), "an operator's route is reported at the first pass only")

	f.installErr = nil
	r.revalidate()
	require.Len(t, f.installs, 1)
	assert.Equal(t, 2, logs.Len(), "the install is reported")

	f.dropPins()
	f.installErr = errRouteNotOurs
	r.revalidate()
	r.revalidate()
	assert.Equal(t, 3, logs.Len(), "and the condition is reported again when it comes back")
}

func TestRoutePinIsSafeForTheConnectPathAndTheRevalidationTogether(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)

	var r routePinner
	addresses := []net.IP{net.ParseIP("203.0.113.7").To4(), net.ParseIP("2001:db8:1::7")}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 50 {
			r.pin(path, addresses[i%len(addresses)])
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			r.revalidate()
		}
	}()
	wg.Wait()

	r.mu.Lock()
	defer r.mu.Unlock()
	require.Len(t, r.mine, 1, "one pin at a time, whichever goroutine ran last")
	assert.Contains(t, r.mine, "2001:db8:1::7/128")
	assert.NotEmpty(t, f.installs)
}

// The pinner holds a pin when the checks are asked for, so each check that runs
// reads the table. The count of reads is what shows that none ran.
func TestRoutePinRevalidationRunsOnlyWhenAPinWasRequested(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)
	resetRoutePins(t)
	t.Setenv(pppRouteEnv, path)

	pinServerRoute(&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443})
	count := func() (reads, installs int) {
		routePins.mu.Lock()
		defer routePins.mu.Unlock()
		return len(f.families), len(f.installs)
	}
	reads, installs := count()
	require.Equal(t, 1, installs)
	routePins.revalidate()
	checked, _ := count()
	require.Greater(t, checked, reads, "a check of this pinner reads the table")

	t.Setenv(pppRouteEnv, "")
	reads, installs = count()
	stop := startRoutePinRevalidation(time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	stop()

	readsAfter, installsAfter := count()
	assert.Equal(t, reads, readsAfter, "a client that was not asked to pin starts no check")
	assert.Equal(t, installs, installsAfter)
}

func TestRoutePinRevalidationRunsUntilItIsStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)
	resetRoutePins(t)
	t.Setenv(pppRouteEnv, path)

	pinServerRoute(&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443})
	installed := func() int {
		routePins.mu.Lock()
		defer routePins.mu.Unlock()
		return len(f.installs)
	}
	require.Equal(t, 1, installed())

	stop := startRoutePinRevalidation(time.Millisecond)
	t.Cleanup(stop)

	routePins.mu.Lock()
	f.dropPins()
	routePins.mu.Unlock()
	require.Eventually(t, func() bool { return installed() == 2 }, 10*time.Second, time.Millisecond,
		"the pin that was removed under the live session is installed again")

	stop()
	stop()
	reads := len(f.families)
	f.dropPins()
	time.Sleep(20 * time.Millisecond)
	assert.Len(t, f.families, reads, "no check runs after the stop returned")
	assert.Len(t, f.installs, 2)
}

func TestHoldRestartUnlessSignalledSkipsTheHoldForASignalAlreadyThere(t *testing.T) {
	t.Setenv(pppStatusEnv, filepath.Join(t.TempDir(), "hysteria-wan.status"))
	saved := pppProcStart
	t.Cleanup(func() { pppProcStart = saved })
	pppProcStart = time.Now()

	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	start := time.Now()
	holdRestartUnlessSignalled(signals)

	assert.Less(t, time.Since(start), pppRestartFloor/2,
		"a stop request that has arrived means nothing restarts this process")
	assert.Empty(t, signals, "the signal is taken from the channel")
}

func TestHoldRestartUnlessSignalledHoldsWhenNoSignalArrived(t *testing.T) {
	const remainder = 60 * time.Millisecond

	t.Setenv(pppStatusEnv, filepath.Join(t.TempDir(), "hysteria-wan.status"))
	saved := pppProcStart
	t.Cleanup(func() { pppProcStart = saved })
	start := time.Now()
	pppProcStart = start.Add(remainder - pppRestartFloor)

	holdRestartUnlessSignalled(make(chan os.Signal, 1))

	assert.GreaterOrEqual(t, time.Since(start), remainder)
}

// The hang-up is sent two times and the guard channel is read two times. The
// runtime hands one signal to every registered channel before it takes the next
// one, so when the second arrives at the guard the first has reached every
// channel that asked for it.
func TestRoutePinHangupIsNotRegisteredWithoutARequestToPin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot send itself a hang-up on Windows")
	}
	t.Setenv(pppRouteEnv, "")
	assert.False(t, routePinRequested())

	guard := make(chan os.Signal, 2)
	signal.Notify(guard, syscall.SIGHUP)
	signals := make(chan os.Signal, 2)
	notifyRoutePinHangup(signals)
	t.Cleanup(func() {
		signal.Stop(signals)
		signal.Stop(guard)
	})

	self, err := os.FindProcess(os.Getpid())
	require.NoError(t, err)
	for range 2 {
		require.NoError(t, self.Signal(syscall.SIGHUP))
		select {
		case <-guard:
		case <-time.After(10 * time.Second):
			t.Fatal("the hang-up was not delivered to the guard channel")
		}
	}
	assert.Empty(t, signals, "a client that was not asked to pin registers nothing for the hang-up")

	t.Setenv(pppRouteEnv, filepath.Join(t.TempDir(), "hysteria-wan-1.pins"))
	assert.True(t, routePinRequested())
}

func TestConnectUnlessSignalledReturnsWhatConnectReturned(t *testing.T) {
	refused := errors.New("the server refused the handshake")

	got, finished := connectUnlessSignalled(func() (client.Client, error) {
		return nil, refused
	}, make(chan os.Signal, 1))

	assert.True(t, finished)
	assert.Nil(t, got.Client)
	assert.ErrorIs(t, got.Err, refused)
}

// The first handshake of a client whose server does not answer: the config
// function has pinned the address, the handshake is waiting, and the request to
// stop arrives. The caller releases on its way out, and the attempt it left
// running then comes round to its config function a second time.
func TestRoutePinIsGoneWhenASignalInterruptsTheFirstHandshake(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)
	resetRoutePins(t)
	t.Setenv(pppRouteEnv, path)

	server := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}
	signals := make(chan os.Signal, 1)
	pinned := make(chan struct{})
	resume := make(chan struct{})
	retried := make(chan struct{})

	go func() {
		<-pinned
		signals <- syscall.SIGTERM
	}()

	got, finished := connectUnlessSignalled(func() (client.Client, error) {
		pinServerRoute(server)
		close(pinned)
		<-resume
		pinServerRoute(server)
		close(retried)
		return nil, errors.New("the handshake timed out")
	}, signals)

	require.False(t, finished, "the signal must win over a handshake that is still waiting")
	assert.Nil(t, got.Client)
	assert.NoError(t, got.Err)
	require.Len(t, f.installs, 1)
	require.Len(t, readRoutePins(path), 1)

	releaseServerRoutes()

	require.Len(t, f.removes, 1)
	assert.Equal(t, "203.0.113.7/32", f.removes[0].Dst)
	assert.True(t, ledgerGone(t, path))

	close(resume)
	select {
	case <-retried:
	case <-time.After(10 * time.Second):
		t.Fatal("the abandoned attempt never reached its second config call")
	}

	routePins.mu.Lock()
	defer routePins.mu.Unlock()
	assert.Len(t, f.installs, 1, "the attempt left running must not pin again after the release")
	assert.True(t, ledgerGone(t, path))
}

func TestRoutePinHangupIsDeliveredWhenAskedToPin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot send itself a hang-up on Windows")
	}
	t.Setenv(pppRouteEnv, filepath.Join(t.TempDir(), "hysteria-wan-1.pins"))
	signals := make(chan os.Signal, 1)
	notifyRoutePinHangup(signals)
	t.Cleanup(func() { signal.Stop(signals) })

	self, err := os.FindProcess(os.Getpid())
	require.NoError(t, err)
	require.NoError(t, self.Signal(syscall.SIGHUP))

	select {
	case got := <-signals:
		assert.Equal(t, syscall.SIGHUP, got)
	case <-time.After(10 * time.Second):
		t.Fatal("the hang-up was not delivered to the channel")
	}
}

func TestConnectClientHandsTheReconnectableClientThePinnedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	f := underlay(t)
	resetRoutePins(t)
	t.Setenv(pppRouteEnv, path)

	config := clientConfig{Server: "203.0.113.7:443", Auth: "test"}
	config.QUIC.InitStreamReceiveWindow = 1

	c, err := connectClient(config, func(client.Client, *client.HandshakeInfo, int) {})

	require.Error(t, err, "a receive window below the minimum is refused before anything is dialled")
	assert.Nil(t, c)
	require.Len(t, f.installs, 1, "the config function connectClient passes on is the one that pins")
	assert.Equal(t, "203.0.113.7/32", f.installs[0].Dst.String())
}

// callsFunc reports whether stmt is a bare call of the named function, which is
// either "name" or "pkg.name".
func callsFunc(stmt ast.Stmt, name string) bool {
	expr, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := expr.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	return calleeName(call) == name
}

// calleeName renders the function a call names as "name" or "receiver.name", and
// as the empty string for anything else.
func calleeName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		if x, ok := fn.X.(*ast.Ident); ok {
			return x.Name + "." + fn.Sel.Name
		}
	}
	return ""
}

// fatalSites walks the statements of one function and sorts every logger.Fatal
// after a given position by whether releaseServerRoutes is called before it, in
// its own block or in one that encloses it.
type fatalSites struct {
	after     token.Pos
	guarded   []token.Pos
	unguarded []token.Pos
}

func (a *fatalSites) block(stmts []ast.Stmt, released bool) {
	for _, stmt := range stmts {
		switch {
		case callsFunc(stmt, "releaseServerRoutes"):
			released = true
		case callsFunc(stmt, "logger.Fatal") && stmt.Pos() > a.after:
			if released {
				a.guarded = append(a.guarded, stmt.Pos())
			} else {
				a.unguarded = append(a.unguarded, stmt.Pos())
			}
		}
		a.nested(stmt, released)
	}
}

func (a *fatalSites) nested(stmt ast.Stmt, released bool) {
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		a.block(s.List, released)
	case *ast.IfStmt:
		a.block(s.Body.List, released)
		if s.Else != nil {
			a.nested(s.Else, released)
		}
	case *ast.ForStmt:
		a.block(s.Body.List, released)
	case *ast.RangeStmt:
		a.block(s.Body.List, released)
	case *ast.SwitchStmt:
		a.block(s.Body.List, released)
	case *ast.TypeSwitchStmt:
		a.block(s.Body.List, released)
	case *ast.SelectStmt:
		a.block(s.Body.List, released)
	case *ast.CaseClause:
		a.block(s.Body, released)
	case *ast.CommClause:
		a.block(s.Body, released)
	case *ast.LabeledStmt:
		a.nested(s.Stmt, released)
	}
}

// clientSourceFunc parses client.go and returns one of its top-level functions.
func clientSourceFunc(t *testing.T, fset *token.FileSet, name string) *ast.FuncDecl {
	t.Helper()
	file, err := parser.ParseFile(fset, "client.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
			return fn
		}
	}
	require.FailNow(t, "client.go has no function "+name)
	return nil
}

// conditionName renders an if condition that is one identifier, or the negation
// of one, as "name" or "!name", and anything else as the empty string.
func conditionName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.UnaryExpr:
		if x, ok := e.X.(*ast.Ident); ok && e.Op == token.NOT {
			return "!" + x.Name
		}
	}
	return ""
}

// callCount counts the calls of the named function anywhere under node.
func callCount(node ast.Node, name string) int {
	count := 0
	ast.Inspect(node, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && calleeName(call) == name {
			count++
		}
		return true
	})
	return count
}

// callsOf collects the calls of the named function anywhere under node.
func callsOf(node ast.Node, name string) []*ast.CallExpr {
	var found []*ast.CallExpr
	ast.Inspect(node, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && calleeName(call) == name {
			found = append(found, call)
		}
		return true
	})
	return found
}

// operandName renders an identifier as "name" and a selector on an identifier as
// "x.name", and anything else as the empty string.
func operandName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		if x, ok := e.X.(*ast.Ident); ok {
			return x.Name + "." + e.Sel.Name
		}
	}
	return ""
}

// operandNames renders each expression as operandName does.
func operandNames(exprs []ast.Expr) []string {
	names := make([]string, 0, len(exprs))
	for _, expr := range exprs {
		names = append(names, operandName(expr))
	}
	return names
}

// callAssignment is an assignment whose right side is one call and nothing
// else: no operator, no parentheses and no second value.
type callAssignment struct {
	targets []ast.Expr
	call    *ast.CallExpr
}

// callAssignments collects the assignments anywhere under node whose right side
// is one call of the named function and nothing else.
func callAssignments(node ast.Node, name string) []callAssignment {
	var found []callAssignment
	ast.Inspect(node, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return true
		}
		if call, ok := assign.Rhs[0].(*ast.CallExpr); ok && calleeName(call) == name {
			found = append(found, callAssignment{targets: assign.Lhs, call: call})
		}
		return true
	})
	return found
}

// assignmentCount counts the places anywhere under node where an assignment has
// the named variable on its left side.
func assignmentCount(node ast.Node, variable string) int {
	count := 0
	ast.Inspect(node, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, target := range assign.Lhs {
			if operandName(target) == variable {
				count++
			}
		}
		return true
	})
	return count
}

// statementLists collects every list of statements under node: each block, and
// the body of each case of a switch or a select.
func statementLists(node ast.Node) [][]ast.Stmt {
	var lists [][]ast.Stmt
	ast.Inspect(node, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.BlockStmt:
			lists = append(lists, s.List)
		case *ast.CaseClause:
			lists = append(lists, s.Body)
		case *ast.CommClause:
			lists = append(lists, s.Body)
		}
		return true
	})
	return lists
}

// A client that is asked to pin has its stop signals and the hang-up routed to
// its channel before the first connect, connects through connectUnlessSignalled,
// and returns through its deferred release when a signal wins. A client that is
// not asked to pin connects directly and registers its signals after the connect,
// so a signal during its first connect ends the process.
//
// The decision is the result of routePinRequested and of nothing else, and both
// registrations are for the same two stop signals on the channel the connect
// waits on. The names of the decision, of that channel and of the result of the
// connect are read from the source and not assumed.
func TestClientCommandHandlesSignalsEarlyOnlyWhenItPins(t *testing.T) {
	fset := token.NewFileSet()
	run := clientSourceFunc(t, fset, "runClient")

	decisions := callAssignments(run.Body, "routePinRequested")
	require.Len(t, decisions, 1, "runClient takes its decision to pin from one bare call of routePinRequested")
	require.Len(t, decisions[0].targets, 1)
	pinning := operandName(decisions[0].targets[0])
	require.NotEmpty(t, pinning, "the decision to pin has no name")
	assert.Equal(t, 1, assignmentCount(run.Body, pinning),
		"the decision to pin is assigned one time, from routePinRequested")

	var early, connect, late *ast.IfStmt
	for _, stmt := range run.Body.List {
		branch, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		switch cond := conditionName(branch.Cond); {
		case cond == pinning && callCount(branch.Body, "connectUnlessSignalled") > 0:
			connect = branch
		case cond == pinning && callCount(branch.Body, "signal.Notify") > 0:
			early = branch
		case cond == "!"+pinning && callCount(branch.Body, "signal.Notify") > 0:
			late = branch
		}
	}
	require.NotNil(t, early, "runClient has no early signal registration for a client that pins")
	require.NotNil(t, connect, "runClient does not connect a client that pins through connectUnlessSignalled")
	require.NotNil(t, late, "runClient has no signal registration for a client that does not pin")

	attempts := callAssignments(connect.Body, "connectUnlessSignalled")
	require.Len(t, attempts, 1, "a client that pins connects one time, through connectUnlessSignalled")
	require.Len(t, attempts[0].targets, 2)
	finished := operandName(attempts[0].targets[1])
	require.NotEmpty(t, finished, "runClient does not keep whether the connect finished")
	require.Len(t, attempts[0].call.Args, 2)
	channel := operandName(attempts[0].call.Args[1])
	require.NotEmpty(t, channel, "the channel the connect waits on has no name")

	for _, branch := range []*ast.IfStmt{early, late} {
		registrations := callsOf(branch.Body, "signal.Notify")
		require.Len(t, registrations, 1, "the branch at %s registers one time", fset.Position(branch.Pos()))
		args := operandNames(registrations[0].Args)
		require.NotEmpty(t, args)
		assert.Equal(t, channel, args[0],
			"the registration at %s is not for the channel the connect waits on", fset.Position(branch.Pos()))
		assert.ElementsMatch(t, []string{"os.Interrupt", "syscall.SIGTERM"}, args[1:],
			"the registration at %s is not for the two stop signals", fset.Position(branch.Pos()))
	}

	hangups := callsOf(early.Body, "notifyRoutePinHangup")
	require.Len(t, hangups, 1, "the hang-up is routed to the channel with the stop signals")
	assert.Equal(t, []string{channel}, operandNames(hangups[0].Args))
	assert.Less(t, int(early.End()), int(connect.Pos()), "a client that pins registers before it connects")
	assert.Less(t, int(connect.End()), int(late.Pos()), "a client that does not pin registers after it connects")
	assert.Equal(t, 2, callCount(run.Body, "signal.Notify"),
		"every signal registration of runClient is in one of the two branches")
	assert.Equal(t, 1, callCount(run.Body, "notifyRoutePinHangup"))

	direct, ok := connect.Else.(*ast.BlockStmt)
	require.True(t, ok, "a client that does not pin has its own connect branch")
	assert.Equal(t, 1, callCount(direct, "connectClient"))
	assert.Zero(t, callCount(direct, "connectUnlessSignalled"))

	var interrupted *ast.IfStmt
	for _, stmt := range connect.Body.List {
		if branch, ok := stmt.(*ast.IfStmt); ok && conditionName(branch.Cond) == "!"+finished {
			interrupted = branch
		}
	}
	require.NotNil(t, interrupted, "runClient does not handle a signal that wins over the first connect")
	require.NotEmpty(t, interrupted.Body.List)
	_, returns := interrupted.Body.List[len(interrupted.Body.List)-1].(*ast.ReturnStmt)
	assert.True(t, returns, "a signal during the first connect leaves through the deferred release")
	assert.Equal(t, 1, callCount(interrupted.Body, "signal.Stop"),
		"and hands later signals back to the runtime before it leaves")
	assert.Zero(t, callCount(interrupted.Body, "os.Exit"))
}

// The revalidation starts after the connect and has ended before each release:
// its stop is deferred after the release is, so it runs first, and it is called
// in front of each release that precedes a logger.Fatal.
func TestClientCommandEndsTheRevalidationBeforeItReleases(t *testing.T) {
	fset := token.NewFileSet()
	run := clientSourceFunc(t, fset, "runClient")

	var connectPos, releaseDefer, startPos, stopDefer token.Pos
	stopName := ""
	ast.Inspect(run.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && calleeName(call) == "connectUnlessSignalled" && connectPos == token.NoPos {
			connectPos = call.Pos()
		}
		return true
	})
	for _, stmt := range run.Body.List {
		switch s := stmt.(type) {
		case *ast.DeferStmt:
			switch name := calleeName(s.Call); {
			case name == "releaseServerRoutes" && releaseDefer == token.NoPos:
				releaseDefer = s.Pos()
			case stopName != "" && name == stopName && stopDefer == token.NoPos:
				stopDefer = s.Pos()
			}
		case *ast.AssignStmt:
			if len(s.Lhs) != 1 || len(s.Rhs) != 1 {
				continue
			}
			call, isCall := s.Rhs[0].(*ast.CallExpr)
			target, isIdent := s.Lhs[0].(*ast.Ident)
			if isCall && isIdent && calleeName(call) == "startRoutePinRevalidation" {
				stopName, startPos = target.Name, s.Pos()
				require.Len(t, call.Args, 1)
				interval, ok := call.Args[0].(*ast.Ident)
				require.True(t, ok)
				assert.Equal(t, "routePinRevalidateInterval", interval.Name)
			}
		}
	}
	require.NotEqual(t, token.NoPos, connectPos)
	require.NotEqual(t, token.NoPos, releaseDefer, "runClient does not defer releaseServerRoutes")
	require.NotEqual(t, token.NoPos, startPos, "runClient does not start the revalidation")
	require.NotEqual(t, token.NoPos, stopDefer, "runClient does not defer the end of the revalidation")
	assert.Less(t, int(connectPos), int(startPos), "the revalidation starts when the client is connected")
	assert.Less(t, int(releaseDefer), int(stopDefer),
		"the end of the revalidation is deferred after the release, so that it runs before it")

	guarded := 0
	for _, list := range statementLists(run.Body) {
		for i, stmt := range list {
			if !callsFunc(stmt, "releaseServerRoutes") || stmt.Pos() < startPos {
				continue
			}
			guarded++
			require.Positive(t, i, "the release at %s has no statement before it", fset.Position(stmt.Pos()))
			assert.True(t, callsFunc(list[i-1], stopName),
				"the release at %s is not preceded by the end of the revalidation", fset.Position(stmt.Pos()))
		}
	}
	assert.GreaterOrEqual(t, guarded, 2,
		"runClient is expected to release by hand on the TUN and runner failure paths")
}

// The wiring between the client command and the pin is three properties of the
// source of client.go that no handshake-free test can reach by running it: every
// reconnectable client is built from pinnedConfig, runClient defers the release
// before it connects, and every logger.Fatal that runClient reaches after the
// connect has a release in front of it. They are read off the syntax tree.
func TestClientCommandIsWiredToTheRoutePin(t *testing.T) {
	fset := token.NewFileSet()

	connect := clientSourceFunc(t, fset, "connectClient")
	built := 0
	ast.Inspect(connect.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || calleeName(call) != "client.NewReconnectableClient" {
			return true
		}
		built++
		require.NotEmpty(t, call.Args)
		configFunc, ok := call.Args[0].(*ast.SelectorExpr)
		require.True(t, ok, "the config function at %s is not a method value", fset.Position(call.Pos()))
		assert.Equal(t, "pinnedConfig", configFunc.Sel.Name,
			"the reconnectable client at %s is not built from pinnedConfig", fset.Position(call.Pos()))
		return true
	})
	assert.Positive(t, built, "connectClient builds no reconnectable client")

	run := clientSourceFunc(t, fset, "runClient")
	var connectPos, deferPos token.Pos
	ast.Inspect(run.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.CallExpr:
			if calleeName(s) == "connectUnlessSignalled" && connectPos == token.NoPos {
				connectPos = s.Pos()
			}
		case *ast.DeferStmt:
			if calleeName(s.Call) == "releaseServerRoutes" && deferPos == token.NoPos {
				deferPos = s.Pos()
			}
		}
		return true
	})
	require.NotEqual(t, token.NoPos, connectPos, "runClient does not connect through connectUnlessSignalled")
	require.NotEqual(t, token.NoPos, deferPos, "runClient does not defer releaseServerRoutes")
	assert.Less(t, int(deferPos), int(connectPos), "the release must be deferred before the first thing that can pin")

	sites := fatalSites{after: connectPos}
	sites.block(run.Body.List, false)
	unguarded := make([]string, 0, len(sites.unguarded))
	for _, pos := range sites.unguarded {
		unguarded = append(unguarded, fset.Position(pos).String())
	}
	assert.Empty(t, unguarded, "logger.Fatal after the connect with no releaseServerRoutes before it: %s",
		strings.Join(unguarded, ", "))
	assert.GreaterOrEqual(t, len(sites.guarded), 3,
		"runClient is expected to end in logger.Fatal on the connect, TUN and runner failure paths")
}
