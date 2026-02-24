//go:build linux

package cmd

import (
	"errors"
	"net"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// The kernel half of the server route pin. Everything that decides anything is
// in client_route.go; this only reads table main, installs one route and removes
// it again.

// routeKernel is the part of the netlink binding the route pin calls, and nothing
// else.
//
// The three functions below reach the binding through one, so that what they
// decide -- which next hop of a multipath route to copy, when an incumbent may be
// replaced, what a delete is matched on -- can be exercised against a routing
// table held in memory. *netlink.Handle satisfies it as it
// stands, and the zero Handle is what the binding's own package-level functions
// use.
type routeKernel interface {
	RouteListFiltered(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error)
	RouteAdd(route *netlink.Route) error
	RouteReplace(route *netlink.Route) error
	RouteDel(route *netlink.Route) error
	LinkList() ([]netlink.Link, error)
}

// routeParents is listRouteParents against the kernel this process runs on.
func routeParents(family int) ([]routeCandidate, error) {
	return listRouteParents(&netlink.Handle{}, family)
}

// routeInstall is installRoutePlan against the kernel this process runs on.
func routeInstall(p routePlan) error {
	return installRoutePlan(&netlink.Handle{}, p)
}

// routeRemove is removeRoutePin against the kernel this process runs on.
func routeRemove(p routePin) error {
	return removeRoutePin(&netlink.Handle{}, p)
}

// listRouteParents lists table main for one family, reduced to what the selection
// rule needs.
//
// The table filter is explicit, and it is not decoration. Without RT_FILTER_TABLE
// this binding returns table main only -- which sounds like the same thing and is
// not, because the filter is what makes route.Table trustworthy on the entries it
// does return, and the rule below refuses anything that is not main. Asking for
// main by name means the two agree.
//
// An IPv6 route that carries a source prefix arrives here looking exactly like
// one that does not. The binding decodes RTA_PREFSRC, and has no field for
// RTA_SRC or for the source prefix length in the route header, so a
// source-specific default in main is listed as a plain default and can be chosen
// as a parent. The pin copied from it has no source prefix of its own: it carries
// every packet to the server out of that route's device and next hop, with
// whatever source address the kernel selects for that device.
//
// The route protocol is carried through, so that the selection rule can tell one
// of our own pins from the route it was copied from. The dump is of the whole
// table and a pin is in it; a pin with no protocol on it is chosen as its own
// parent at every revalidation.
//
// An ECMP route carries its next hops in RTA_MULTIPATH and leaves RTA_GATEWAY
// empty. A gateway read straight off such a route is nil, which the pin installs
// as "directly connected" and which sends the server's packets out of an
// interface with no gateway to hand them to. The gateway and the device of the
// first next hop are taken. A pin is one route with one next hop, and every hop
// of a balanced default is by construction a path to the same place; picking one
// costs the balancing for this single flow and nothing else.
//
// The on-link flag is read from the route, and from the next hop that is copied
// when the route is a multipath one, because the pin needs it to be accepted.
//
// A link dump that fails is an error of the whole call. Without the names no
// candidate can be checked against the hysteria devices, and a list of unnamed
// candidates reads to the selection rule as a table with no usable route, which
// is a different statement from "the table could not be read".
func listRouteParents(k routeKernel, family int) ([]routeCandidate, error) {
	af := unix.AF_INET
	if family == routeFamilyV6 {
		af = unix.AF_INET6
	}

	routes, err := k.RouteListFiltered(af,
		&netlink.Route{Table: rtTableMain}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}

	names, err := routeLinkNames(k)
	if err != nil {
		return nil, err
	}
	out := make([]routeCandidate, 0, len(routes))
	for i := range routes {
		rt := &routes[i]
		c := routeCandidate{
			Family: family,
			Dst:    rt.Dst,
			Src:    rt.Src,
			Metric: rt.Priority,
			Table:  rt.Table,
			Type:   rt.Type,
			Proto:  int(rt.Protocol),
		}
		if len(rt.MultiPath) > 0 {
			nh := rt.MultiPath[0]
			c.Gw = nh.Gw
			c.LinkIndex = nh.LinkIndex
			c.OnLink = nh.Flags&int(netlink.FLAG_ONLINK) != 0
		} else {
			c.Gw = rt.Gw
			c.LinkIndex = rt.LinkIndex
			c.OnLink = rt.Flags&int(netlink.FLAG_ONLINK) != 0
		}
		c.Dev = names[c.LinkIndex]
		out = append(out, c)
	}
	return out, nil
}

// routeLinkNames maps interface index to name in one dump that serves every
// route of the list. A dump that fails is reported: the names are then not known, and an
// empty map would say that no interface has one.
func routeLinkNames(k routeKernel) (map[int]string, error) {
	links, err := k.LinkList()
	if err != nil {
		return nil, err
	}
	out := make(map[int]string, len(links))
	for _, l := range links {
		a := l.Attrs()
		out[a.Index] = a.Name
	}
	return out, nil
}

// routePlanToNetlink renders a plan as the route the kernel is asked for.
//
// The on-link flag qualifies a gateway, so it is set only on a plan that has
// one: the kernel refuses the flag on a route with no next hop.
//
// A parent that was directly connected gives a pin with no next hop. Such a
// route says scope link, or the kernel refuses it with ENETUNREACH: there is no
// gateway for it to resolve.
func routePlanToNetlink(p routePlan) *netlink.Route {
	rt := &netlink.Route{
		Dst:       p.Dst,
		Gw:        p.Gw,
		Src:       p.Src,
		LinkIndex: p.LinkIndex,
		Table:     rtTableMain,
		Type:      rtTypeUnicast,
		Protocol:  netlink.RouteProtocol(hysteriaRouteProto),
		Scope:     netlink.SCOPE_UNIVERSE,
	}
	if p.OnLink && p.Gw != nil {
		rt.SetFlag(netlink.FLAG_ONLINK)
	}
	if p.Gw == nil {
		rt.Scope = netlink.SCOPE_LINK
	}
	return rt
}

// installRoutePlan adds the pin, and replaces an incumbent only when the
// incumbent is one of ours.
//
// Add first, deliberately. A replace silently takes over whatever is there, and
// the thing most likely to be there is a host route an operator wrote by hand
// for the same address and the same reason -- which this feature would then own
// and delete at teardown, undoing a piece of their configuration they never told
// us about. The one incumbent worth overriding is a pin from a previous
// generation that nothing swept, and its route protocol says so.
//
// An add that is refused because a route exists, followed by a lookup that
// fails, returns the error of the add. Nothing is claimed, and the add's error
// is the failure the operator has to act on.
//
// An add that is refused because a route exists, followed by a lookup that finds
// no route, means the incumbent went between the two calls. No route is there to
// respect, so the add is made one more time and its result is the answer. "Not
// ours" is the answer only for a lookup that finds routes and none of them a pin.
func installRoutePlan(k routeKernel, p routePlan) error {
	rt := routePlanToNetlink(p)

	err := k.RouteAdd(rt)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.EEXIST) {
		return err
	}

	af := unix.AF_INET
	if p.Dst.IP.To4() == nil {
		af = unix.AF_INET6
	}
	existing, lerr := k.RouteListFiltered(af,
		&netlink.Route{Table: rtTableMain, Dst: p.Dst},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
	if lerr != nil {
		return err
	}
	if len(existing) == 0 {
		return k.RouteAdd(rt)
	}
	for i := range existing {
		if int(existing[i].Protocol) == hysteriaRouteProto {
			return k.RouteReplace(rt)
		}
	}
	return errRouteNotOurs
}

// removeRoutePin deletes one pin, and only ever one of ours.
//
// The delete is matched on the destination, table main and the route protocol,
// and on nothing else. The protocol is what makes it safe: the kernel treats a
// non-zero rtm_protocol as part of the match, so a host route to the same server
// that somebody else installed cannot be deleted by this.
//
// The next hop and the device the ledger recorded are deliberately not sent. Two
// links that dial one address share one route, and whichever of them reconnects
// after the underlay moved replaces that route with a new next hop and records it
// in its own ledger only. The other link's line still names the old one, and a
// delete matched on it would find nothing, be told ESRCH, and leave the route in
// the table with no line anywhere naming it. A gateway left nil sends no
// RTA_GATEWAY, and the output interface index of zero the binding sends in its
// place is no constraint to the kernel in either family.
//
// Scope is sent as "nowhere", which is the kernel's wildcard for a delete. A pin
// copied from a directly connected parent has scope link and one copied from a
// gateway has scope universe, and the ledger records neither; matching on any
// scope is both correct and the only thing the ledger supports.
//
// ESRCH and ENOENT are success: the route is not in the table, which is what was
// asked for.
func removeRoutePin(k routeKernel, p routePin) error {
	_, dst, err := net.ParseCIDR(p.Dst)
	if err != nil {
		return err
	}

	err = k.RouteDel(&netlink.Route{
		Dst:      dst,
		Table:    rtTableMain,
		Protocol: netlink.RouteProtocol(hysteriaRouteProto),
		Scope:    netlink.SCOPE_NOWHERE,
	})
	if err == nil || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}
