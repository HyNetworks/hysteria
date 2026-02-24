//go:build linux

package cmd

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/sagernet/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// kernelListRequest is one RouteListFiltered call as fakeKernel received it.
type kernelListRequest struct {
	family int
	filter netlink.Route
	mask   uint64
}

// fakeKernel is a routing table held in memory that answers the calls in
// routeKernel by the kernel's own matching rules, as far as the route pin relies
// on them.
//
// An add is refused with EEXIST when the table already holds a route to the same
// destination in the same table at the same priority. A delete removes the first
// route that agrees with every field the request constrains -- the destination
// and table always, the protocol when it is not zero, the gateway when one is
// given, the output interface when it is not zero, the scope when it is not
// "nowhere" -- and answers ESRCH when no route does.
//
// Nothing here opens a netlink socket, so no test in this file can read or change
// the routing table of the machine it runs on.
type fakeKernel struct {
	routes []netlink.Route
	links  []netlink.Link

	listErr error
	addErr  error
	delErr  error
	linkErr error

	// addErrOnce, when set, is the answer to the next add only. EEXIST here is an
	// incumbent that is gone by the time the table is looked at.
	addErrOnce error

	lists    []kernelListRequest
	adds     []netlink.Route
	replaces []netlink.Route
	dels     []netlink.Route
}

var _ routeKernel = (*fakeKernel)(nil)

func sameDst(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.String() == b.String()
}

func familyOfDst(dst *net.IPNet) int {
	if dst.IP.To4() != nil {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func (k *fakeKernel) RouteListFiltered(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error) {
	k.lists = append(k.lists, kernelListRequest{family: family, filter: *filter, mask: filterMask})
	if k.listErr != nil {
		return nil, k.listErr
	}
	var out []netlink.Route
	for _, rt := range k.routes {
		if rt.Family != family {
			continue
		}
		if filterMask&netlink.RT_FILTER_TABLE != 0 {
			if rt.Table != filter.Table {
				continue
			}
		} else if rt.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if filterMask&netlink.RT_FILTER_DST != 0 && !sameDst(rt.Dst, filter.Dst) {
			continue
		}
		out = append(out, rt)
	}
	return out, nil
}

func (k *fakeKernel) incumbent(route *netlink.Route) int {
	for i, rt := range k.routes {
		if sameDst(rt.Dst, route.Dst) && rt.Table == route.Table && rt.Priority == route.Priority {
			return i
		}
	}
	return -1
}

func (k *fakeKernel) RouteAdd(route *netlink.Route) error {
	k.adds = append(k.adds, *route)
	if k.addErrOnce != nil {
		err := k.addErrOnce
		k.addErrOnce = nil
		return err
	}
	if k.addErr != nil {
		return k.addErr
	}
	if k.incumbent(route) >= 0 {
		return unix.EEXIST
	}
	stored := *route
	stored.Family = familyOfDst(route.Dst)
	k.routes = append(k.routes, stored)
	return nil
}

func (k *fakeKernel) RouteReplace(route *netlink.Route) error {
	k.replaces = append(k.replaces, *route)
	stored := *route
	stored.Family = familyOfDst(route.Dst)
	if i := k.incumbent(route); i >= 0 {
		k.routes[i] = stored
		return nil
	}
	k.routes = append(k.routes, stored)
	return nil
}

func (k *fakeKernel) RouteDel(route *netlink.Route) error {
	k.dels = append(k.dels, *route)
	if k.delErr != nil {
		return k.delErr
	}
	for i, rt := range k.routes {
		switch {
		case !sameDst(rt.Dst, route.Dst) || rt.Table != route.Table:
			continue
		case route.Protocol != 0 && rt.Protocol != route.Protocol:
			continue
		case route.Gw != nil && !rt.Gw.Equal(route.Gw):
			continue
		case route.LinkIndex != 0 && rt.LinkIndex != route.LinkIndex:
			continue
		case route.Scope != netlink.SCOPE_NOWHERE && rt.Scope != route.Scope:
			continue
		}
		k.routes = append(k.routes[:i], k.routes[i+1:]...)
		return nil
	}
	return unix.ESRCH
}

func (k *fakeKernel) LinkList() ([]netlink.Link, error) {
	if k.linkErr != nil {
		return nil, k.linkErr
	}
	return k.links, nil
}

// routesTo lists what the table holds for one destination.
func (k *fakeKernel) routesTo(dst *net.IPNet) []netlink.Route {
	var out []netlink.Route
	for _, rt := range k.routes {
		if sameDst(rt.Dst, dst) {
			out = append(out, rt)
		}
	}
	return out
}

// use points the three kernel calls of the pinner at this table for the length of
// one test.
func (k *fakeKernel) use(t *testing.T) {
	t.Helper()
	parents, install, remove := readRouteParents, installRoute, removeRoute
	t.Cleanup(func() { readRouteParents, installRoute, removeRoute = parents, install, remove })

	readRouteParents = func(family int) ([]routeCandidate, error) { return listRouteParents(k, family) }
	installRoute = func(p routePlan) error { return installRoutePlan(k, p) }
	removeRoute = func(p routePin) error { return removeRoutePin(k, p) }
}

const (
	testLinkEth0 = 2
	testLinkEth1 = 3
	// RTPROT_STATIC, the protocol of a route an administrator wrote.
	testProtoStatic = 4
)

func testLinks() []netlink.Link {
	return []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: testLinkEth0, Name: "eth0"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: testLinkEth1, Name: "eth1"}},
	}
}

// mainRoute is a unicast IPv4 route in table main; a nil dst is a default route.
func mainRoute(dst *net.IPNet, gw string, link, proto int) netlink.Route {
	rt := netlink.Route{
		Family:    unix.AF_INET,
		Dst:       dst,
		LinkIndex: link,
		Table:     unix.RT_TABLE_MAIN,
		Type:      unix.RTN_UNICAST,
		Protocol:  netlink.RouteProtocol(proto),
		Scope:     netlink.SCOPE_UNIVERSE,
	}
	if gw != "" {
		rt.Gw = net.ParseIP(gw)
	} else {
		rt.Scope = netlink.SCOPE_LINK
	}
	return rt
}

func testPlan(t *testing.T, gw string) routePlan {
	t.Helper()
	p := routePlan{Dst: cidr(t, "203.0.113.7/32"), Dev: "eth0", LinkIndex: testLinkEth0}
	if gw != "" {
		p.Gw = net.ParseIP(gw)
	}
	return p
}

func TestRoutePlanToNetlink(t *testing.T) {
	plan := testPlan(t, "192.0.2.1")
	plan.Src = net.ParseIP("192.0.2.50")

	rt := routePlanToNetlink(plan)
	assert.Equal(t, "203.0.113.7/32", rt.Dst.String())
	assert.Equal(t, "192.0.2.1", rt.Gw.String())
	assert.Equal(t, "192.0.2.50", rt.Src.String())
	assert.Equal(t, testLinkEth0, rt.LinkIndex)
	assert.Equal(t, unix.RT_TABLE_MAIN, rt.Table)
	assert.Equal(t, unix.RTN_UNICAST, rt.Type)
	assert.Equal(t, netlink.RouteProtocol(hysteriaRouteProto), rt.Protocol)
	assert.Equal(t, netlink.SCOPE_UNIVERSE, rt.Scope)

	connected := routePlanToNetlink(testPlan(t, ""))
	assert.Nil(t, connected.Gw)
	assert.Equal(t, netlink.SCOPE_LINK, connected.Scope,
		"a route with no next hop has to say scope link")
	assert.Equal(t, netlink.RouteProtocol(hysteriaRouteProto), connected.Protocol)
}

func TestListRouteParentsAsksForTableMainAndNamesDevices(t *testing.T) {
	wan := mainRoute(nil, "192.0.2.1", testLinkEth0, unix.RTPROT_BOOT)
	wan.Priority = 10
	wan.Src = net.ParseIP("192.0.2.50")
	pin := mainRoute(cidr(t, "203.0.113.7/32"), "192.0.2.1", testLinkEth0, hysteriaRouteProto)
	hole := mainRoute(cidr(t, "198.51.100.0/24"), "", 0, unix.RTPROT_BOOT)
	hole.Type = unix.RTN_BLACKHOLE
	k := &fakeKernel{links: testLinks(), routes: []netlink.Route{wan, pin, hole}}

	cands, err := listRouteParents(k, routeFamilyV4)
	require.NoError(t, err)

	require.Len(t, k.lists, 1)
	assert.Equal(t, unix.AF_INET, k.lists[0].family)
	assert.Equal(t, unix.RT_TABLE_MAIN, k.lists[0].filter.Table)
	assert.Equal(t, uint64(netlink.RT_FILTER_TABLE), k.lists[0].mask)

	require.Len(t, cands, 3)
	assert.Equal(t, routeFamilyV4, cands[0].Family)
	assert.Nil(t, cands[0].Dst)
	assert.Equal(t, "192.0.2.1", cands[0].Gw.String())
	assert.Equal(t, "192.0.2.50", cands[0].Src.String())
	assert.Equal(t, "eth0", cands[0].Dev)
	assert.Equal(t, testLinkEth0, cands[0].LinkIndex)
	assert.Equal(t, 10, cands[0].Metric)
	assert.Equal(t, rtTableMain, cands[0].Table)
	assert.Equal(t, rtTypeUnicast, cands[0].Type)
	assert.Equal(t, unix.RTPROT_BOOT, cands[0].Proto)

	assert.Equal(t, hysteriaRouteProto, cands[1].Proto, "a pin has to arrive marked as one")
	assert.Equal(t, unix.RTN_BLACKHOLE, cands[2].Type)
	assert.Empty(t, cands[2].Dev, "a route with no device has no name to check")

	parent, ok := pickRouteParent(cands, net.ParseIP("203.0.113.7").To4(), nil)
	require.True(t, ok)
	assert.Nil(t, parent.Dst, "the default is the parent, not the pin copied from it")
}

func TestListRouteParentsAsksForTheFamilyOfTheServer(t *testing.T) {
	k := &fakeKernel{links: testLinks()}

	cands, err := listRouteParents(k, routeFamilyV6)
	require.NoError(t, err)
	assert.Empty(t, cands)
	require.Len(t, k.lists, 1)
	assert.Equal(t, unix.AF_INET6, k.lists[0].family)
}

func TestListRouteParentsTakesTheFirstHopOfAMultipathRoute(t *testing.T) {
	balanced := mainRoute(nil, "", 0, unix.RTPROT_BOOT)
	balanced.Scope = netlink.SCOPE_UNIVERSE
	balanced.MultiPath = []*netlink.NexthopInfo{
		{LinkIndex: testLinkEth1, Gw: net.ParseIP("198.51.100.1")},
		{LinkIndex: testLinkEth0, Gw: net.ParseIP("192.0.2.1")},
	}
	k := &fakeKernel{links: testLinks(), routes: []netlink.Route{balanced}}

	cands, err := listRouteParents(k, routeFamilyV4)
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "198.51.100.1", cands[0].Gw.String(),
		"a multipath route keeps its next hops out of the gateway field")
	assert.Equal(t, testLinkEth1, cands[0].LinkIndex)
	assert.Equal(t, "eth1", cands[0].Dev)
}

func TestListRouteParentsReportsALinkDumpThatFails(t *testing.T) {
	refused := errors.New("the link dump failed")
	k := &fakeKernel{
		linkErr: refused,
		routes:  []netlink.Route{mainRoute(nil, "192.0.2.1", testLinkEth0, unix.RTPROT_BOOT)},
	}

	cands, err := listRouteParents(k, routeFamilyV4)
	assert.ErrorIs(t, err, refused, "device names that are not known are not an empty table")
	assert.Nil(t, cands)
}

func TestRoutePinKeepsItsPinsWhenTheLinksCannotBeListed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria-wan-1.pins")
	dst := cidr(t, "203.0.113.7/32")
	k := &fakeKernel{
		links:  testLinks(),
		routes: []netlink.Route{mainRoute(nil, "192.0.2.1", testLinkEth0, unix.RTPROT_BOOT)},
	}
	k.use(t)

	var r routePinner
	r.pin(path, net.ParseIP("203.0.113.7").To4())
	require.Len(t, k.routesTo(dst), 1)

	k.linkErr = errors.New("the link dump failed")
	r.pin(path, net.ParseIP("198.51.100.9").To4())

	assert.Len(t, k.routesTo(dst), 1, "a table that could not be read gives up no pin")
	assert.Empty(t, k.dels)
	assert.Contains(t, r.mine, "203.0.113.7/32")
	assert.Len(t, readRoutePins(path), 1)
}

func TestListRouteParentsCarriesTheOnLinkFlag(t *testing.T) {
	plain := mainRoute(cidr(t, "198.51.100.0/24"), "192.0.2.1", testLinkEth0, unix.RTPROT_BOOT)
	onlink := mainRoute(nil, "203.0.113.1", testLinkEth0, unix.RTPROT_BOOT)
	onlink.SetFlag(netlink.FLAG_ONLINK)
	balanced := mainRoute(cidr(t, "192.0.2.0/24"), "", 0, unix.RTPROT_BOOT)
	balanced.Scope = netlink.SCOPE_UNIVERSE
	balanced.MultiPath = []*netlink.NexthopInfo{
		{LinkIndex: testLinkEth1, Gw: net.ParseIP("203.0.113.2"), Flags: int(netlink.FLAG_ONLINK)},
		{LinkIndex: testLinkEth0, Gw: net.ParseIP("192.0.2.1")},
	}
	k := &fakeKernel{links: testLinks(), routes: []netlink.Route{plain, onlink, balanced}}

	cands, err := listRouteParents(k, routeFamilyV4)
	require.NoError(t, err)
	require.Len(t, cands, 3)
	assert.False(t, cands[0].OnLink)
	assert.True(t, cands[1].OnLink, "the flag of the route is carried")
	assert.True(t, cands[2].OnLink, "and so is the flag of the next hop that is copied")
}

func TestRoutePlanToNetlinkSetsTheOnLinkFlagOnAGateway(t *testing.T) {
	plan := testPlan(t, "203.0.113.1")
	assert.Zero(t, routePlanToNetlink(plan).Flags)

	plan.OnLink = true
	assert.Equal(t, int(netlink.FLAG_ONLINK), routePlanToNetlink(plan).Flags)

	connected := testPlan(t, "")
	connected.OnLink = true
	assert.Zero(t, routePlanToNetlink(connected).Flags, "the flag qualifies a gateway and there is none")
}

func TestInstallRoutePlanAddsAgainWhenTheIncumbentIsGone(t *testing.T) {
	dst := cidr(t, "203.0.113.7/32")
	k := &fakeKernel{
		links:      testLinks(),
		routes:     []netlink.Route{mainRoute(nil, "192.0.2.1", testLinkEth0, unix.RTPROT_BOOT)},
		addErrOnce: unix.EEXIST,
	}

	require.NoError(t, installRoutePlan(k, testPlan(t, "192.0.2.1")),
		"no route is there to respect, so the pin is installed")

	assert.Len(t, k.adds, 2)
	assert.Empty(t, k.replaces)
	installed := k.routesTo(dst)
	require.Len(t, installed, 1)
	assert.Equal(t, netlink.RouteProtocol(hysteriaRouteProto), installed[0].Protocol)
}

func TestInstallRoutePlanReportsTheSecondAddWhenItFails(t *testing.T) {
	k := &fakeKernel{
		links:      testLinks(),
		addErrOnce: unix.EEXIST,
		addErr:     unix.ENETUNREACH,
	}

	err := installRoutePlan(k, testPlan(t, "192.0.2.1"))

	assert.ErrorIs(t, err, unix.ENETUNREACH)
	assert.NotErrorIs(t, err, errRouteNotOurs, "an empty lookup is not an operator's route")
	assert.Len(t, k.adds, 2)
}

func TestListRouteParentsReportsADumpThatFails(t *testing.T) {
	refused := errors.New("the route dump failed")
	k := &fakeKernel{links: testLinks(), listErr: refused}

	cands, err := listRouteParents(k, routeFamilyV4)
	assert.ErrorIs(t, err, refused)
	assert.Nil(t, cands)
}

func TestInstallRoutePlanAddsAHostRoute(t *testing.T) {
	k := &fakeKernel{
		links:  testLinks(),
		routes: []netlink.Route{mainRoute(nil, "192.0.2.1", testLinkEth0, unix.RTPROT_BOOT)},
	}

	require.NoError(t, installRoutePlan(k, testPlan(t, "192.0.2.1")))

	installed := k.routesTo(cidr(t, "203.0.113.7/32"))
	require.Len(t, installed, 1)
	assert.Equal(t, netlink.RouteProtocol(hysteriaRouteProto), installed[0].Protocol)
	assert.Equal(t, "192.0.2.1", installed[0].Gw.String())
	assert.Equal(t, testLinkEth0, installed[0].LinkIndex)
	assert.Empty(t, k.replaces, "a free destination is added, never replaced")
	assert.Empty(t, k.lists, "and nothing is looked up when the add succeeds")
}

func TestInstallRoutePlanReplacesAnEarlierPin(t *testing.T) {
	dst := cidr(t, "203.0.113.7/32")
	k := &fakeKernel{
		links:  testLinks(),
		routes: []netlink.Route{mainRoute(dst, "192.0.2.1", testLinkEth0, hysteriaRouteProto)},
	}

	require.NoError(t, installRoutePlan(k, testPlan(t, "192.0.2.254")))

	require.Len(t, k.replaces, 1)
	installed := k.routesTo(dst)
	require.Len(t, installed, 1, "the earlier pin is replaced in place")
	assert.Equal(t, "192.0.2.254", installed[0].Gw.String())

	require.Len(t, k.lists, 1)
	assert.Equal(t, unix.AF_INET, k.lists[0].family)
	assert.Equal(t, unix.RT_TABLE_MAIN, k.lists[0].filter.Table)
	assert.Equal(t, dst.String(), k.lists[0].filter.Dst.String())
	assert.Equal(t, uint64(netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST), k.lists[0].mask)
}

func TestInstallRoutePlanRefusesToReplaceAnOperatorsRoute(t *testing.T) {
	dst := cidr(t, "203.0.113.7/32")
	k := &fakeKernel{
		links:  testLinks(),
		routes: []netlink.Route{mainRoute(dst, "198.51.100.1", testLinkEth1, testProtoStatic)},
	}

	err := installRoutePlan(k, testPlan(t, "192.0.2.1"))

	assert.ErrorIs(t, err, errRouteNotOurs)
	assert.Empty(t, k.replaces)
	installed := k.routesTo(dst)
	require.Len(t, installed, 1)
	assert.Equal(t, "198.51.100.1", installed[0].Gw.String(), "the operator's route is exactly as it was")
	assert.Equal(t, netlink.RouteProtocol(testProtoStatic), installed[0].Protocol)
}

func TestInstallRoutePlanReportsTheAddWhenTheIncumbentCannotBeLookedUp(t *testing.T) {
	dst := cidr(t, "203.0.113.7/32")
	k := &fakeKernel{
		links:   testLinks(),
		routes:  []netlink.Route{mainRoute(dst, "192.0.2.1", testLinkEth0, hysteriaRouteProto)},
		listErr: errors.New("the route dump failed"),
	}

	err := installRoutePlan(k, testPlan(t, "192.0.2.254"))

	assert.ErrorIs(t, err, unix.EEXIST)
	assert.Empty(t, k.replaces, "an incumbent that could not be identified is not replaced")
}

func TestInstallRoutePlanReportsAnAddTheKernelRefuses(t *testing.T) {
	k := &fakeKernel{links: testLinks(), addErr: unix.EPERM}

	err := installRoutePlan(k, testPlan(t, "192.0.2.1"))

	assert.ErrorIs(t, err, unix.EPERM)
	assert.Empty(t, k.lists)
	assert.Empty(t, k.replaces)
}

func TestInstallRoutePlanLooksAnIPv6IncumbentUpInItsOwnFamily(t *testing.T) {
	dst := cidr(t, "2001:db8:1::7/128")
	incumbent := mainRoute(dst, "fe80::1", testLinkEth0, hysteriaRouteProto)
	incumbent.Family = unix.AF_INET6
	k := &fakeKernel{links: testLinks(), routes: []netlink.Route{incumbent}}

	plan := routePlan{Dst: dst, Gw: net.ParseIP("fe80::2"), Dev: "eth0", LinkIndex: testLinkEth0}
	require.NoError(t, installRoutePlan(k, plan))

	require.Len(t, k.lists, 1)
	assert.Equal(t, unix.AF_INET6, k.lists[0].family)
	require.Len(t, k.replaces, 1)
	assert.Equal(t, "fe80::2", k.routesTo(dst)[0].Gw.String())
}

func TestRemoveRoutePinMatchesOnDestinationAndProtocolOnly(t *testing.T) {
	dst := cidr(t, "203.0.113.7/32")
	k := &fakeKernel{
		links:  testLinks(),
		routes: []netlink.Route{mainRoute(dst, "192.0.2.254", testLinkEth1, hysteriaRouteProto)},
	}

	recorded := routePin{PID: 1234, Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"}
	require.NoError(t, removeRoutePin(k, recorded))

	assert.Empty(t, k.routesTo(dst), "the pin goes whatever next hop and device it has by now")
	require.Len(t, k.dels, 1)
	sent := k.dels[0]
	assert.Equal(t, dst.String(), sent.Dst.String())
	assert.Equal(t, unix.RT_TABLE_MAIN, sent.Table)
	assert.Equal(t, netlink.RouteProtocol(hysteriaRouteProto), sent.Protocol)
	assert.Equal(t, netlink.SCOPE_NOWHERE, sent.Scope)
	assert.Nil(t, sent.Gw, "the recorded next hop is not part of the match")
	assert.Zero(t, sent.LinkIndex, "and neither is the recorded device")
}

func TestRemoveRoutePinLeavesAnOperatorsRouteToTheSameServer(t *testing.T) {
	dst := cidr(t, "203.0.113.7/32")
	k := &fakeKernel{
		links:  testLinks(),
		routes: []netlink.Route{mainRoute(dst, "192.0.2.1", testLinkEth0, testProtoStatic)},
	}

	err := removeRoutePin(k, routePin{PID: 1234, Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"})

	assert.NoError(t, err, "no pin in the table is what was asked for")
	require.Len(t, k.routesTo(dst), 1, "a route under another protocol is not ours to delete")
}

func TestRemoveRoutePinReportsWhatItCannotDo(t *testing.T) {
	k := &fakeKernel{links: testLinks(), delErr: unix.EPERM}

	err := removeRoutePin(k, routePin{PID: 1234, Dst: "203.0.113.7/32", Gw: "192.0.2.1", Dev: "eth0"})
	assert.ErrorIs(t, err, unix.EPERM)

	err = removeRoutePin(k, routePin{PID: 1234, Dst: "not-a-prefix", Gw: "192.0.2.1", Dev: "eth0"})
	assert.Error(t, err)
	assert.Len(t, k.dels, 1, "a destination that does not parse never reaches the kernel")

	k.delErr = unix.ENOENT
	assert.NoError(t, removeRoutePin(k, routePin{PID: 1234, Dst: "203.0.113.7/32", Dev: "eth0"}))
}

// Two links dial one address and share one route. The underlay's gateway moves;
// the link that reconnects replaces the route and records the new next hop in its
// own ledger, while the other link's line still names the old one. The first link
// exits and leaves the route to the second, and the second then gives it up with
// the line it has.
func TestRoutePinSharedByTwoLinksIsRemovedAfterTheGatewayMoved(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "hysteria-wan-1.pins")
	theirs := filepath.Join(dir, "hysteria-wan-2.pins")
	dst := cidr(t, "203.0.113.7/32")
	server := net.ParseIP("203.0.113.7").To4()

	k := &fakeKernel{
		links:  testLinks(),
		routes: []netlink.Route{mainRoute(nil, "192.0.2.1", testLinkEth0, unix.RTPROT_BOOT)},
	}
	k.use(t)

	live, _ := livePID(t)
	seedPin(t, theirs, live, "203.0.113.7/32")

	var r routePinner
	r.pin(mine, server)
	require.Len(t, k.routesTo(dst), 1)
	assert.Equal(t, "192.0.2.1", k.routesTo(dst)[0].Gw.String())

	k.routes[0].Gw = net.ParseIP("192.0.2.254")
	r.pin(mine, server)
	require.Len(t, k.routesTo(dst), 1)
	assert.Equal(t, "192.0.2.254", k.routesTo(dst)[0].Gw.String(), "the reconnect moves the shared route")

	r.release()
	require.Len(t, k.routesTo(dst), 1, "the other link still claims the route")

	stale := readRoutePins(theirs)
	require.Len(t, stale, 1)
	require.Equal(t, "192.0.2.1", stale[0].Gw, "its ledger still names the next hop that is gone")

	require.NoError(t, removeRoutePin(k, stale[0]))
	assert.Empty(t, k.routesTo(dst), "the last claimant removes the route although its line is out of date")
}
