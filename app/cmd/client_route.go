package cmd

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
)

// The server route pin.
//
// A packet this router originates has no inbound interface, so the two policy
// rules described in CLAT-SPLIT-ROUTING.md never match it and the main table is
// the only thing that can choose its path. That is fine until a hysteria
// interface installs a default route into main which beats the WAN's -- from
// that moment this process's own QUIC packets to its server are handed to the
// tunnel they are supposed to be carrying. The tunnel tries to reach its server
// through itself, the handshake never lands, and the interface rebuilds again
// and again with nothing in the log that names the loop.
//
// A host route to the server through the WAN's own next hop settles it. A /32 or
// /128 beats any default whatever the metrics say, so there is no metric to
// tune, and the tunnel's default route is left exactly where it is -- which
// matters, because the CLAT output path depends on that default staying the one
// main picks for everything else.
//
// The client installs the route, because only the client knows which address it
// actually dialled. fillServerAddr resolves the configured name
// with net.ResolveUDPAddr, which is family-agnostic, and the reconnectable client
// re-runs the whole config function on every reconnect -- so one process can dial
// several different addresses, in both families, across its life. A name resolved
// a second time from a shell script is a different answer, and the answer that
// has to be right is the one that is on the wire. Port hopping needs nothing
// extra: a host route ignores ports.
//
// Not to be confused with ppp.sstp.serverRoute in client_ppp.go. That hands an
// address to the ppp-sstp binary as an argument and lets it decide what to do
// with it; this installs a kernel route and owns it for the life of the process.

// pppRouteEnv names the ledger this process records its pins in, and setting it
// is what turns the feature on.
//
// The same shape as HYSTERIA_PPP_STATE, HYSTERIA_PPP_MTU and HYSTERIA_PPP_BYTES
// beside it: the protocol handler decides where a per-slot file lives, hands the
// path over, and an unset variable means the client is not running under that
// handler and must touch nothing. A client somebody runs from a shell to reach a
// proxy has no business rewriting the routing table.
const pppRouteEnv = "HYSTERIA_PPP_ROUTE"

// The route protocol number every pin is tagged with, so a sweep can recognise
// its own work and never delete an operator's own host route to the same server.
//
// The number is what the kernel stores and matches on. It has no name in
// /etc/iproute2/rt_protos.d, a directory that belongs to iproute2 and that only
// iproute2's own ip reads, so a route listing shows a pin as "proto 158" on
// every router.
const hysteriaRouteProto = 158

// The two families, as small integers, so that the selection rule below and the
// test over it build on every platform this client builds on. x/sys/unix has
// AF_INET on only some of them.
const (
	routeFamilyV4 = 4
	routeFamilyV6 = 6
)

// The two kernel constants the selection rule compares against, spelled out here
// for the same reason.
const (
	rtTableMain   = 254
	rtTypeUnicast = 1
)

// hysteriaDevPrefix starts the name hysteria.sh gives a device when the operator
// did not set pppname: "hy-" followed by the first twelve characters of the
// interface name. isHysteriaDevice applies it beside the device list read from
// the meta files, so that the device of an interface whose meta file could not
// be written is still recognised as a tunnel.
const hysteriaDevPrefix = "hy-"

// routePinLedgerGlob finds every slot's ledger on every hysteria interface this
// router has set up.
//
// All of them, and not merely this slot's, because the question they are read to
// answer -- is any live process still using this route? -- has a "yes" that can
// come from another interface entirely. Two bundles pointed at the same
// concentrator keep separate ledgers and pin the same address.
const routePinLedgerGlob = "hysteria-*.pins"

// errRouteNotOurs says the address already has a route that this package did not
// install. Such a route is reported and stays as it is: an operator who wrote a
// host route to their concentrator by hand meant it, and a pin in its place is
// this feature quietly undoing the configuration it is meant to protect.
var errRouteNotOurs = errors.New("an existing route to the server was not installed by hysteria")

// routeCandidate is one route from table main, reduced to what choosing a parent
// needs. Kept separate from the netlink type so that the rule below is a pure
// function over plain data and can be tested without a routing table.
type routeCandidate struct {
	Family int
	// Dst is nil for a default route, which is the whole point of the field: a
	// default matches every address of its family at prefix length zero.
	Dst       *net.IPNet
	Gw        net.IP
	Src       net.IP
	Dev       string
	LinkIndex int
	Metric    int
	Table     int
	Type      int

	// Proto is the route protocol the kernel stores, and it is here so that the
	// rule below can recognise a pin -- ours or another slot's -- and refuse to
	// copy it.
	//
	// A /32 or /128 is the longest prefix there is, so at a revalidation the pin
	// itself is the best candidate for its own parent. A comparison against it
	// finds the recorded next hop identical to itself and reports that nothing
	// moved -- in the very case a revalidation exists to catch, because a stale
	// pin is a pin whose gateway is gone.
	Proto int

	// OnLink says that the route tells the kernel to treat its gateway as
	// reachable on the device although no connected prefix covers it. A pin
	// copied from such a route needs the same statement, or the kernel refuses
	// the pin because it cannot resolve the gateway.
	OnLink bool
}

// routePlan is one host route this process wants installed.
type routePlan struct {
	Dst *net.IPNet
	Gw  net.IP
	// Src is the parent's preferred source, carried through to the pin so that
	// the kernel does not pick one again. A /32 with no preferred source lets
	// ip_route_output choose the source by its own rules, and once the tunnel is
	// up that can be the PPP interface's address -- so the server answers to an
	// address whose return path is the tunnel, which is the loop this route
	// exists to break, arriving by the other door.
	Src       net.IP
	Dev       string
	LinkIndex int

	// OnLink is the parent's on-link statement about Gw, carried to the pin.
	OnLink bool
}

// routePin is one line of the ledger: a route that was installed, and the pid
// that owns it.
//
// The pid is what makes a post-mortem sweep safe. A supervisor cleaning up after
// a link that has just died sees the ledger of the generation that died; the next
// generation may already have claimed the same slot and re-pinned the same
// address, and without an owner recorded the sweep would delete the live pin it
// has no way to tell apart from the dead one.
//
// It is also what lets one route be claimed by more than one process at a time,
// which is not an anomaly but an ordinary consequence of two links dialling one
// address -- see renounce. A line is a claim on a route and not a record of
// having installed it: the process that created a route is not necessarily the
// last one to need it. hysteria_pins_sweep and the status collector parse a line
// as exactly four fields.
type routePin struct {
	PID int
	Dst string
	// Gw is empty when the parent was directly connected, which is written as a
	// bare "-" in the file so that every line has the same field count and a
	// shell can read it with "read -r pid dst gw dev".
	Gw  string
	Dev string
}

func (c routeCandidate) prefixLen() int {
	if c.Dst == nil {
		return 0
	}
	ones, _ := c.Dst.Mask.Size()
	return ones
}

func (c routeCandidate) covers(ip net.IP) bool {
	if c.Dst == nil {
		return true
	}
	return c.Dst.Contains(ip)
}

func routeFamilyOf(ip net.IP) int {
	if ip.To4() != nil {
		return routeFamilyV4
	}
	return routeFamilyV6
}

// hostPrefix turns an address into the /32 or /128 that will be pinned.
func hostPrefix(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}
}

// pickRouteParent chooses the route whose next hop a pin should copy: longest
// prefix first, then lowest metric.
//
// That is netifd's own rule from __find_ip_route_target, and the pin follows the
// same rule on purpose. netifd is what installed most of what is in main and
// what will install the next version of it, so a pin derived by a different rule
// would disagree with the router's own idea of where a packet goes --
// occasionally, on exactly the multi-uplink configurations where being wrong
// costs the most.
//
// Four kinds of candidate are dropped before the comparison, and each of them is
// a way the pin could be worse than no pin at all:
//
// A route this package installed, recognised by its route protocol. A pin is a
// /32 or /128, so it is the longest prefix in the table for its own address and
// wins every comparison against the route it was copied from -- which would make
// each revalidation compare a pin against itself, find it unchanged, and leave a
// next hop that is gone in place. Another slot's pin to the same server
// is dropped for the same reason: it is a copy of the underlay's next hop, not
// the underlay.
//
// A route in a table other than main. The pin goes into main, so a next hop
// borrowed from somewhere else describes a path these packets will not take. It
// also silently breaks the comparison: another table's default ties with main's
// on prefix length, and if it happens to have no gateway the winner reads as
// "directly connected" and the pin is installed with no next hop at all.
//
// A route that is not plain unicast. Copying the next hop of a blackhole,
// unreachable or prohibit entry would install a pin that drops the very packets
// it exists to let through -- the one outcome this feature must never produce,
// because it takes the server off the router entirely and nothing recovers from
// it without manual intervention.
//
// A route out of one of our own devices. That is the loop itself: the tunnel's
// own default route is a perfectly good longest-prefix match for the server, and
// copying its next hop would pin the server to the tunnel it is reached through.
//
// A candidate whose device could not be named is dropped too. It cannot be
// checked against the list of ours, and guessing "not ours" is guessing in the
// direction that produces the loop.
//
// A route that only carries traffic from a particular source prefix is not among
// them. A candidate has no field that says so, because the collector cannot see
// the restriction -- listRouteParents in client_route_linux.go says why -- and so
// a source-specific default in main competes here as the plain default it
// arrives as.
//
// An exact tie on prefix length and metric keeps the first candidate seen. The
// kernel's dump order is stable within a boot, so the pin copies the same one of
// two identical routes at every reconnect.
func pickRouteParent(cands []routeCandidate, ip net.IP, ours map[string]struct{}) (routeCandidate, bool) {
	family := routeFamilyOf(ip)
	var best routeCandidate
	found := false

	for _, c := range cands {
		if c.Family != family {
			continue
		}
		if c.Table != rtTableMain {
			continue
		}
		if c.Proto == hysteriaRouteProto {
			continue
		}
		if c.Type != rtTypeUnicast {
			continue
		}
		if c.Dev == "" || isHysteriaDevice(c.Dev, ours) {
			continue
		}
		if !c.covers(ip) {
			continue
		}
		if found {
			if c.prefixLen() < best.prefixLen() {
				continue
			}
			if c.prefixLen() == best.prefixLen() && c.Metric >= best.Metric {
				continue
			}
		}
		best = c
		found = true
	}

	return best, found
}

func isHysteriaDevice(dev string, ours map[string]struct{}) bool {
	if dev == "" {
		return false
	}
	if _, ok := ours[dev]; ok {
		return true
	}
	return strings.HasPrefix(dev, hysteriaDevPrefix)
}

// hysteriaDeviceSet reads back the device name of every hysteria interface this
// router has set up, so that none of them can be chosen as a pin's parent.
//
// The meta files are the source because they exist for exactly this class of
// question: mode 644, no credential in them, written by setup before pppd starts
// and removed by teardown. They also cover the case a name prefix cannot -- an
// operator who set pppname gets a device called whatever they chose, and its
// default route is just as fatal a parent as hy-wan's would be.
//
// Every hysteria interface on the router is read, not only this one's. A second
// bundle's default route is a candidate for this bundle's pin, and pinning one
// tunnel's server inside another tunnel fails in exactly the same way as pinning
// it inside its own, with the added charm of only happening when both are up.
//
// The second result says whether every meta file was read to its end. A file
// that is gone between the listing and the open belongs to an interface that was
// torn down, and is a complete answer. A file that is there and does not open, or
// a read that stops part way, may hide the name of a tunnel device, and a set
// that lacks it answers "not ours" for that device -- so the caller is told that
// the set is not complete and decides nothing from it.
func hysteriaDeviceSet(dir string) (map[string]struct{}, bool) {
	out := make(map[string]struct{})
	matches, err := filepath.Glob(filepath.Join(dir, "hysteria-*.meta"))
	if err != nil {
		return out, false
	}
	complete := true
	for _, name := range matches {
		f, err := os.Open(name)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				complete = false
			}
			continue
		}
		s := bufio.NewScanner(f)
		for s.Scan() {
			key, value, ok := strings.Cut(s.Text(), "=")
			if ok && key == "ifname" && value != "" {
				out[value] = struct{}{}
			}
		}
		if s.Err() != nil {
			complete = false
		}
		_ = f.Close()
	}
	return out, complete
}

// routePinLine renders one ledger entry. Four space-separated fields, in an order
// a shell reads with a single "read -r".
func routePinLine(p routePin) string {
	gw := p.Gw
	if gw == "" {
		gw = "-"
	}
	return strconv.Itoa(p.PID) + " " + p.Dst + " " + gw + " " + p.Dev
}

// parseRoutePinLine reads one back, and refuses anything it does not fully
// understand.
//
// /var/run is tmpfs and world-readable, and what this returns is fed to a route
// deletion. A line that is not exactly four fields, or whose destination is not a
// prefix, or whose gateway is not an address, is not a record this process wrote
// -- and acting on it would be acting on whatever somebody else put there.
func parseRoutePinLine(s string) (routePin, bool) {
	f := strings.Fields(s)
	if len(f) != 4 {
		return routePin{}, false
	}
	pid, err := strconv.Atoi(f[0])
	if err != nil || pid <= 0 {
		return routePin{}, false
	}
	if _, _, err := net.ParseCIDR(f[1]); err != nil {
		return routePin{}, false
	}
	gw := f[2]
	if gw == "-" {
		gw = ""
	} else if net.ParseIP(gw) == nil {
		return routePin{}, false
	}
	if f[3] == "" || strings.ContainsAny(f[3], "/") {
		return routePin{}, false
	}
	return routePin{PID: pid, Dst: f[1], Gw: gw, Dev: f[3]}, true
}

// scanRoutePins reads a ledger and says whether it managed to read the whole of
// it.
//
// The second answer is for routeClaimedElsewhere, which asks a question -- does
// any live process still need this route? -- where "I could not look" and
// "nobody does" must not come out of the function as the same word, and for
// adopt, which takes a ledger over only from a reading of all of it. A file that
// is not there is a complete answer and reads as an empty ledger. A file that is
// there and would not open, or a scan that stopped part way down it, is not: what
// it did not read is exactly what it was asked about.
func scanRoutePins(path string) ([]routePin, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()

	var out []routePin
	s := bufio.NewScanner(f)
	for s.Scan() {
		if p, ok := parseRoutePinLine(s.Text()); ok {
			out = append(out, p)
		}
	}
	return out, s.Err() == nil
}

// writeRoutePins replaces the ledger, or removes it when there is nothing left to
// record.
//
// An empty ledger is removed and not written, because the shell sweep globs for
// these files: an empty one is a file that it opens and scans at every teardown
// although it describes nothing.
//
// Written to a temporary and renamed, like every other file this client publishes:
// a reader arriving between the truncate and the write of a plain create sees an
// empty ledger and concludes there is nothing to sweep.
func writeRoutePins(path string, pins []routePin) error {
	if len(pins) == 0 {
		err := os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}

	var b strings.Builder
	for _, p := range pins {
		b.WriteString(routePinLine(p))
		b.WriteString("\n")
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// processAlive reports whether a pid still names a running process.
//
// The question is asked with signal 0, which is the check the shell makes with
// "kill -0", so the two cannot disagree about a pid that both of them look at. A
// signal that is refused for lack of permission reached a process that exists
// and belongs to another user, so that answer is "yes". On a platform where
// sending a signal is not how the question is asked the answer is "no", which is
// safe here only because the ledger is never written on such a platform --
// pppRouteEnv is set by the OpenWrt handler and by nothing else.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// routeClaimedElsewhere reports whether any ledger on this router still names dst
// with an owner that is alive and is not this process.
//
// Every ledger in the directory is read, and not only this slot's, because the
// claim that matters most comes from another file: two hysteria interfaces
// pointed at the same concentrator keep separate ledgers and pin the same
// address, and so do two slots of one interface whose servers resolve alike.
//
// Lines carrying our own pid are skipped. In our own ledger they are the claims
// this process is in the middle of giving up, and anywhere else they are the
// residue of a dead client whose pid the kernel handed to us -- neither is
// somebody else who still needs the route.
//
// The second return value is the one a caller must not flatten into the first. A
// file that matched the glob and could not be read may hold the very claim being
// asked about, and answering "nobody" there is how a live link silently loses its
// pin. A glob that does not expand is the same answer for the same reason. It
// cannot occur with the fixed pattern above, and the error is handled all the
// same, so that the answer does not rest on the pattern staying as it is.
func routeClaimedElsewhere(dir, dst string, self int) (claimed, known bool) {
	matches, err := filepath.Glob(filepath.Join(dir, routePinLedgerGlob))
	if err != nil {
		return false, false
	}
	known = true
	for _, name := range matches {
		pins, ok := scanRoutePins(name)
		if !ok {
			known = false
			continue
		}
		for _, p := range pins {
			if p.Dst == dst && p.PID != self && processAlive(p.PID) {
				return true, true
			}
		}
	}
	return false, known
}

// routePinResult is how one pass over an address ended.
type routePinResult int

const (
	routePinNotTried routePinResult = iota
	routePinLedgerUnread
	routePinTableUnread
	routePinDevicesUnread
	routePinNoParent
	routePinNotOurs
	routePinRefused
	routePinHeld
)

// routePinner owns every pin this process installed.
//
// mu guards every field. The connect path and the revalidation during a live
// session run on different goroutines, and each of them holds mu from its first
// look at the state to its last write of the ledger.
type routePinner struct {
	mu      sync.Mutex
	path    string
	adopted bool

	// last is the address most recently given to pin, kept whether or not a pin
	// was installed for it, and nil until the first call. It is the address a
	// revalidation checks.
	last net.IP

	// reported is the destination and the result of the pass that last wrote a
	// log line about a pass that installed nothing. A pass that ends the same way
	// for the same destination writes no second line, so a condition that lasts
	// is reported one time and not at every revalidation.
	reportedDst string
	reported    routePinResult

	// released is set by the first release and never cleared. A pinner that has
	// given its routes back installs no more of them: release runs because the
	// process is on its way out, and the flag keeps a reconnect that is still in
	// flight on another goroutine from pinning its address after the last thing
	// that can remove the route has run.
	released bool

	// mine is what this process installed, keyed by destination prefix so that a
	// reconnect to an address already pinned is a no-op rather than a second
	// install.
	mine map[string]routePin

	// foreign is every ledger line that is not this process's own, as the file
	// held them the last time it could be read to the end. Nothing here touches
	// those routes; they are carried through so that rewriting the file does not
	// silently drop somebody else's record.
	foreign []routePin
}

var routePins routePinner

// routeFatalExit is what the fatal hook hands the entry to once the pins are
// gone: zap's own write-then-exit.
//
// A variable so that a test can take the logger initLogger really builds through
// a real Fatal and still be running afterwards. Only the tests ever assign to it.
var routeFatalExit zapcore.CheckWriteHook = zapcore.WriteThenFatal

// The three calls that touch the kernel, reached through variables so that the
// decision code in this file can be exercised against a routing table that does
// not exist.
//
// Only the tests ever assign to these. The build tag is what chooses the real
// implementation -- netlink on Linux, the refusing no-ops in client_route_other.go
// everywhere else. The Linux logic behind them has a seam of its own, routeKernel,
// and its tests are in client_route_linux_test.go; only the three wrappers that
// open a netlink socket need a kernel to run.
var (
	readRouteParents = routeParents
	installRoute     = routeInstall
	removeRoute      = routeRemove
)

// pinnedConfig is clientConfig.Config with the pin attached, and it is what the
// reconnectable client is handed.
//
// Config is not only the client's. "ping", "speedtest" and "share" build their
// configuration through it too, and not one of them has anything that runs on
// the way out: a host route installed for one of them stays in the table, owned
// by a pid that does not exist, until the shell's next teardown. Only the client
// command lives long enough to own a route and only the client command gives it
// back, so only the client command calls this, and the call is the gate of the
// route pin.
//
// Everything the pin needs about timing follows from where this sits.
// reconnectableClientImpl calls it and then hands the result straight to
// NewClient, so the route is installed after the address is resolved and before
// the handshake is sent -- and again on every reconnect, which is what makes a
// server whose name resolves somewhere else next time, or to the other family,
// get a route for where it actually went.
func (c *clientConfig) pinnedConfig() (*client.Config, error) {
	hyConfig, err := c.Config()
	if err != nil {
		return nil, err
	}
	pinServerRoute(hyConfig.ServerAddr)
	return hyConfig, nil
}

// pinServerRoute installs the host route for the address this client is about to
// dial, if the protocol handler asked for one.
func pinServerRoute(addr net.Addr) {
	path := os.Getenv(pppRouteEnv)
	if path == "" {
		return
	}
	ip := routePinTarget(addr)
	if ip == nil {
		return
	}
	routePins.pin(path, ip)
}

// releaseServerRoutes removes every pin this process installed.
//
// Called on the way out: from the deferred call in runClient, from the three
// sites there that end in logger.Fatal once a pin can exist, and from the fatal
// hook below, which is the one that makes the cover complete. Safe to call more
// than once and safe to call having pinned nothing -- an unarmed pinner has
// nothing to remove -- which is what lets all of them exist without any of them
// having to know about the others.
//
// It is also final. Nothing is pinned after the first call, so a reconnect still
// running on another goroutine cannot put a route back behind it.
//
// It is still only the first of three layers: a process killed outright runs none
// of them, which is why the ledger records an owner and the shell sweeps it.
func releaseServerRoutes() {
	routePins.release()
}

// routeFatalOption is the zap option that makes logger.Fatal give the pins back
// before the process goes, and it is not optional.
//
// The deferred releaseServerRoutes in runClient looks like it covers every exit
// and does not. zap's Fatal ends in os.Exit, os.Exit runs no deferred function,
// and logger.Fatal is reached from a great many places once the config function
// has installed a pin. Three of them are on runClient's own path and call
// releaseServerRoutes by hand; the rest do not, and the worst of them is on no
// path this file can see -- mimic.Start is handed a callback that calls Fatal and
// invokes it from the watchdog goroutine, at any moment in the life of the link
// and long after the route is in the table. Each site that is missed leaves a /32
// or /128 in main pointing at a next hop nobody maintains, and the shell sweep
// does not collect it until the interface is torn down.
//
// The hook sits on the one funnel every Fatal goes through, which makes the
// release a property of the program and not a list of call sites somebody has to
// remember to extend.
//
// What is left over is the hard kill -- SIGKILL, a panic on another goroutine,
// the power cut -- and that is exactly what the ledger and hysteria_pins_sweep
// are for.
func routeFatalOption() zap.Option {
	return zap.WithFatalHook(releaseRoutesThenExit{then: routeFatalExit})
}

// releaseRoutesThenExit drops the pins and then does whatever zap was going to do
// anyway.
//
// The follow-on action is a field so that the hook can be tested: a hook whose
// last statement is os.Exit cannot be exercised from inside the process it
// exits. Outside the tests the field holds zapcore.WriteThenFatal.
type releaseRoutesThenExit struct {
	then zapcore.CheckWriteHook
}

// OnWrite runs after the entry has reached the cores -- that is zap's order, not
// a coincidence -- so the line saying why the process is dying is already out
// when the routes go.
func (h releaseRoutesThenExit) OnWrite(ce *zapcore.CheckedEntry, fields []zapcore.Field) {
	releaseServerRoutes()
	h.then.OnWrite(ce, fields)
}

// routePinTarget is the address about to be dialled, or nil when there is nothing
// worth pinning.
//
// A loopback, unspecified or multicast address cannot be a concentrator, and a
// host route to one of them is at best noise in the table. This is also the guard
// that keeps a misconfiguration from turning into a route: the address arrives
// from a resolver, and a name that resolves to 0.0.0.0 is a thing that happens.
func routePinTarget(addr net.Addr) net.IP {
	var ip net.IP
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *udphop.UDPHopAddr:
		ip = a.IP
	}
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

// routeGwString renders a next hop the way the ledger records it: the empty
// string for a parent that was directly connected.
func routeGwString(gw net.IP) string {
	if gw == nil {
		return ""
	}
	return gw.String()
}

// routePinInTable reports whether one of our pins for this address is still in
// the dump the parent selection was made from.
//
// The answer is read out of that same dump: the question costs nothing once the
// table has been listed, and the answer closes a gap the next-hop comparison
// alone leaves open. The kernel deletes a route whose preferred source address
// is removed from the box, and a DHCP renew that hands out a new address does
// exactly that -- so the pin can be gone while the parent it was copied from is
// unchanged, and a comparison of next hops would see nothing to do and leave the
// address unpinned for the life of the link.
func routePinInTable(cands []routeCandidate, dst *net.IPNet) bool {
	want := dst.String()
	for _, c := range cands {
		if c.Proto != hysteriaRouteProto || c.Table != rtTableMain || c.Dst == nil {
			continue
		}
		if c.Dst.String() == want {
			return true
		}
	}
	return false
}

// routePinStale says whether an address that is already pinned has to be pinned
// again.
//
// Two ways it can be: the pin is not in the table, which routePinInTable
// explains, or the parent's next hop or device is not the one the pin records.
// The second is the one that hurts. The WAN's default route changing gateway on
// the same device is an ordinary DHCP renew, and the kernel does not touch our
// /32 when it happens: the pin goes on pointing at a next hop that is gone, which
// is the black hole this whole file exists to avoid, arriving with the pin's
// owner still alive so that no sweep applies to it. Left alone it does right
// itself, because with no transport pppd reaches its LCP echo failure limit and
// the teardown removes the pin -- but that is an outage for each gateway change,
// ended by a side effect and not by design.
//
// The comparison is field by field against what the ledger holds, so that a pin
// adopted from a previous generation of this slot is revalidated on the same
// terms as one this process installed itself.
func routePinStale(prev routePin, parent routeCandidate, present bool) bool {
	if !present {
		return true
	}
	return prev.Gw != routeGwString(parent.Gw) || prev.Dev != parent.Dev
}

// routePinRevalidateInterval is the time between two checks of the pin during a
// live session.
//
// A pin that is gone, or that names a next hop that is gone, leaves the QUIC
// connection without a usable path, and the connection gives up when its idle
// timeout ends. The pin has to be back before that, so the interval is a small
// part of the client's default idle timeout of 30 seconds. One check is one dump
// of table main.
const routePinRevalidateInterval = 5 * time.Second

// pin installs the host route for the address the client is about to dial, or
// checks the one already there, and remembers the address for revalidate.
//
// A pinner that has been released does nothing at all.
func (r *routePinner) pin(path string, ip net.IP) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.released {
		return
	}
	r.path = path
	r.last = append(net.IP(nil), ip...)
	r.check(ip)
}

// revalidate checks the pin for the address last given to pin, and installs it
// again when it is not as it has to be.
//
// The config function calls pin only before a handshake, and a session that
// carries traffic makes no handshake. During that session the kernel removes the
// pin when the uplink device loses its address, a renewed lease moves the
// gateway under it, and another process that gives up the same address at the
// moment this one installs it removes the route this one relies on. A pin that
// another process or the kernel removed is installed again at the next call, a
// pin whose parent moved follows it, and an address that had no parent when it
// was dialled gets its pin when a parent appears.
//
// A call before the first pin and a call after release do nothing. A call that
// finds the pin in table main with an unchanged parent installs nothing and does
// not write the ledger.
func (r *routePinner) revalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.released || r.last == nil {
		return
	}
	r.check(r.last)
}

// settle records how the present pass ended, and reports whether the pass
// before it ended differently or was for another destination.
func (r *routePinner) settle(dst string, result routePinResult) bool {
	same := r.reportedDst == dst && r.reported == result
	r.reportedDst, r.reported = dst, result
	return !same
}

// check is one pass over one address: it reads table main, chooses the parent
// and installs or replaces the pin when the pin is absent or its parent moved.
// The caller holds mu.
//
// The table is read for an address that is already pinned too, because the
// underlay is free to move between two passes. A pass runs before each handshake
// and at each revalidation.
//
// A ledger that cannot be read to its end is not taken over: the pass installs
// nothing and writes nothing, and the next pass reads the ledger again. The
// same holds for a set of hysteria devices that is not complete, because a
// parent chosen from it can be a tunnel.
//
// When no route in main reaches the address outside the tunnel, nothing is
// installed. A pin with no next hop to copy is a route to nowhere: it takes the
// server off this router entirely, so that not even the WAN can reach it, and
// nothing recovers until somebody deletes the route by hand. With the table left
// alone the packets keep the path they have, which is at worst the loop this
// feature prevents and at best correct. An address that is already pinned keeps
// its pin in that case too: having no candidate at all is what a WAN that is
// momentarily down looks like, and removing the pin hands the server's packets
// straight back to the tunnel's default route.
//
// One call to installRoute serves the first pin and the re-pin. routeInstall adds
// first and replaces only an incumbent that carries our route protocol, so an
// address whose parent moved takes the replace branch by construction, and an
// operator's own host route is refused at every pass.
//
// One pin at a time, and that holds on the paths that install nothing as well as
// on the one that does. A link dials one address at a time, but not always the
// same one: a name that resolves round-robin, or to both families, gives a
// different answer on each reconnect. After an install, and also when the address
// gets no pin -- nothing in main reaches it outside the tunnel, it already has a
// route somebody else installed, or the kernel refused the install -- the pins
// this process holds for other addresses are given up before returning. The
// connection they belonged to is over, and a ledger line for an address this link
// has stopped dialling tells the status page the link is pinned to somewhere it
// is not. They go through renounce and not through a bare removeRoute, because an
// address this link has stopped dialling can be the address the link beside it
// still dials. The pin for the address of the pass is never given up here, and
// neither is anything when the ledger, the table or the device set could not be
// read: what could not be read says nothing about where the link is going.
//
// A pass that installs writes one log line, and the line says which of three
// cases it was: the first pin for the address, a pin that was gone from the
// table, or a parent that moved. A pass that installs nothing writes its line
// only when the pass before it ended differently.
func (r *routePinner) check(ip net.IP) {
	dst := hostPrefix(ip)

	if !r.adopted && !r.adopt(r.path) {
		if r.settle(dst.String(), routePinLedgerUnread) {
			logger.Warn("cannot read the route pin ledger to its end, leaving the server route alone",
				zap.String("server", ip.String()), zap.String("path", r.path))
		}
		return
	}

	prev, pinned := r.mine[dst.String()]

	cands, err := readRouteParents(routeFamilyOf(ip))
	if err != nil {
		if r.settle(dst.String(), routePinTableUnread) {
			logger.Warn("cannot read the main routing table, leaving the server route alone",
				zap.String("server", ip.String()), zap.Error(err))
		}
		return
	}

	ours, complete := hysteriaDeviceSet(filepath.Dir(r.path))
	if !complete {
		if r.settle(dst.String(), routePinDevicesUnread) {
			logger.Warn("cannot read the device names of every hysteria interface, leaving the server route alone",
				zap.String("server", ip.String()))
		}
		return
	}

	parent, ok := pickRouteParent(cands, ip, ours)
	if !ok {
		if r.settle(dst.String(), routePinNoParent) {
			logger.Warn("no route in the main table can reach the server outside the tunnel, "+
				"not pinning it", zap.String("server", ip.String()))
		}
		r.abandonOtherPins(dst.String())
		return
	}

	present := routePinInTable(cands, dst)
	if pinned && !routePinStale(prev, parent, present) {
		r.settle(dst.String(), routePinHeld)
		return
	}

	plan := routePlan{
		Dst:       dst,
		Gw:        parent.Gw,
		Src:       parent.Src,
		Dev:       parent.Dev,
		LinkIndex: parent.LinkIndex,
		OnLink:    parent.OnLink,
	}
	if err := installRoute(plan); err != nil {
		if errors.Is(err, errRouteNotOurs) {
			if r.settle(dst.String(), routePinNotOurs) {
				logger.Info("the server already has a route this package did not install, leaving it alone",
					zap.String("server", dst.String()))
			}
			r.abandonOtherPins(dst.String())
			return
		}
		if r.settle(dst.String(), routePinRefused) {
			logger.Warn("cannot pin the server address to the underlay",
				zap.String("server", dst.String()), zap.Error(err))
		}
		r.abandonOtherPins(dst.String())
		return
	}
	r.settle(dst.String(), routePinHeld)

	gw := routeGwString(parent.Gw)
	pin := routePin{PID: os.Getpid(), Dst: dst.String(), Gw: gw, Dev: parent.Dev}
	r.mine[pin.Dst] = pin

	r.renounce(r.pinsOtherThan(pin.Dst))

	switch {
	case !pinned:
		logger.Info("pinned the server address to the underlay",
			zap.String("route", pin.Dst), zap.String("via", gw), zap.String("dev", pin.Dev))
	case !present:
		logger.Info("the server route pin was no longer in the main table, pinned the server address again",
			zap.String("route", pin.Dst), zap.String("via", gw), zap.String("dev", pin.Dev))
	default:
		logger.Info("the underlay's next hop moved, re-pinned the server address",
			zap.String("route", pin.Dst), zap.String("via", gw), zap.String("dev", pin.Dev),
			zap.String("was-via", prev.Gw), zap.String("was-dev", prev.Dev))
	}
}

// pinsOtherThan lists every pin this process holds for an address other than dst.
func (r *routePinner) pinsOtherThan(dst string) []routePin {
	others := make([]routePin, 0, len(r.mine))
	for held, p := range r.mine {
		if held == dst {
			continue
		}
		others = append(others, p)
	}
	return others
}

// abandonOtherPins gives up every pin this process holds for an address other
// than dst, and leaves the ledger untouched when there is none.
func (r *routePinner) abandonOtherPins(dst string) {
	if others := r.pinsOtherThan(dst); len(others) > 0 {
		r.renounce(others)
	}
}

// adopt takes over the ledger left behind by whoever held this slot last.
//
// A slot's claim is not handed on until its previous owner is dead, so what is in
// this file when we arrive is the remains of a process that never got to remove
// its own routes. Giving them up here is what stops a pin to a server this slot
// has stopped dialling from outliving every process that knew about it: the supervisor
// sweeps run at teardown, and an interface that stays up for months has no
// teardown.
//
// A line whose owner is still alive is left strictly alone -- route and record
// both. It should not be possible, the claim pool being what it is, but the cost
// of being wrong about that is deleting a live pin, so it is checked rather than
// assumed.
//
// A line under this process's own pid is the line of a previous holder whose pid
// was recycled onto this process. This process owns it, and removes its route on
// the way out with everything else. A line whose owner is dead is given up
// through renounce, which first checks every other ledger on the router: a route
// that a dead generation of this slot installed can be the route a live link
// elsewhere relies on.
//
// The result says whether the ledger was taken over. A ledger that is there and
// cannot be read to its end is not: the lines that were not read are records of
// routes, and a rewrite of the file from a part of it loses them. The pinner then
// stays as it was and the file is not written.
func (r *routePinner) adopt(path string) bool {
	onDisk, complete := scanRoutePins(path)
	if !complete {
		return false
	}
	r.path = path
	r.adopted = true
	r.mine = make(map[string]routePin)

	self := os.Getpid()
	var stale []routePin
	for _, p := range onDisk {
		switch {
		case p.PID == self:
			r.mine[p.Dst] = p
		case processAlive(p.PID):
			r.foreign = append(r.foreign, p)
		default:
			stale = append(stale, p)
		}
	}
	if len(stale) > 0 {
		r.renounce(stale)
	}
	return true
}

// renounce gives up the pins named here: this process's claim on them first, and
// then the routes themselves -- but only the ones no other live process claims.
//
// The order is the whole of it, and it is not an implementation detail.
//
// Two clients can legitimately dial the same address. The same host listed twice
// in the server list gives two slots the same server; two hysteria interfaces can
// be pointed at one concentrator; and two different names can resolve to one
// address, which needs nothing at all to be misconfigured -- round-robin A
// records and anycast front ends both do it, and a pin is by the address that was
// resolved rather than by the name that was written down. Whichever client gets
// there first installs the route; the second is told EEXIST, sees our own route
// protocol on the incumbent and replaces it. Both ledgers then name the same /32,
// and both of them are right to.
//
// A route does not go because this process is finished with it. The survivor's
// ledger still claims the route and its pid is alive, so no sweep applies to it,
// and without the route the survivor's own packets to its own server go into the
// tunnel the survivor carries until its next revalidation installs the pin again:
// the loop this file exists to prevent, reached from the inside.
//
// So a route goes only when nobody else claims it. That leaves the mirror hazard
// -- a route no live process claims is the stale next hop hysteria_pins_sweep's
// header warns about -- and the order below is what closes it without taking a
// lock. The ledger is rewritten before the scan, so from the moment a process has
// decided to give a route up it is invisible to anyone scanning afterwards. Two
// clients exiting at the same instant therefore cannot both leave it to the
// other: for both to skip, each would have to have scanned before the other
// renounced, and each renounces before it scans, which are two orderings that
// cannot both hold. Either one of them removes the route, or both do, and the
// second removal is a no-op the kernel reports as ESRCH.
//
// The claim goes only where the line really is this process's: a dead
// generation's line for an address this process has itself pinned does not
// delete the record of the live pin. For such an address one record is given up
// and the other is kept, and the route stays.
//
// When the other ledgers cannot all be read, the question has no good answer and
// gets the one that can still be recovered from. The route stays and its line
// goes back into the ledger, because a route left behind with no record naming
// it is the black hole nothing on this router can find again, while a record
// whose owner is about to die is what hysteria_pins_sweep resolves -- and the
// sweep asks the same question again when it does. The line goes back under this
// process's pid, also when it arrived under the pid of a dead generation of this
// slot: a line in the name of a process that does not exist lets the first sweep
// take away a route this process relies on.
//
// A removal that the kernel refuses is handled the same way. The ledger was
// flushed before the scan, so the line is restored under this process's pid and
// the sweep, which finds its work by reading these files, can find the route.
// The platform implementation folds ESRCH and ENOENT into success, so an error
// from removeRoute means a route that is still in the table.
//
// What is left over is the process that never runs this at all -- SIGKILL, the
// power cut -- and that is what the pid on each line and hysteria_pins_sweep are
// for. The sweep makes the same check over the same files, so a dead owner's line
// does not take a live claimant's route with it either.
func (r *routePinner) renounce(gone []routePin) {
	for _, p := range gone {
		if cur, ok := r.mine[p.Dst]; ok && cur.PID == p.PID {
			delete(r.mine, p.Dst)
		}
	}
	r.flush(gone)

	dir := filepath.Dir(r.path)
	self := os.Getpid()
	restored := false
	for _, p := range gone {
		if _, still := r.mine[p.Dst]; still {
			continue
		}
		claimed, known := routeClaimedElsewhere(dir, p.Dst, self)
		switch {
		case !known:
			p.PID = self
			r.mine[p.Dst] = p
			restored = true
			logger.Warn("cannot tell whether another link still pins this server address, "+
				"leaving the route and its ledger line for the sweep",
				zap.String("route", p.Dst))
		case claimed:
			logger.Info("another link still pins this server address, leaving its route in place",
				zap.String("route", p.Dst))
		default:
			if err := removeRoute(p); err != nil {
				p.PID = self
				r.mine[p.Dst] = p
				restored = true
				logger.Warn("cannot remove the server route pin, "+
					"keeping its ledger line so the sweep can collect it",
					zap.String("route", p.Dst), zap.Error(err))
			}
		}
	}
	if restored {
		r.flush(gone)
	}
}

// release gives up every pin this process holds, and closes the pinner.
//
// Closed first and unconditionally, so that a release which arrives before the
// first pin -- a signal during the first handshake -- still stops the pin that
// handshake's config function is about to ask for.
//
// A pinner that holds no pin has nothing to give up and does not touch the
// ledger: a later generation of the slot can own the file by then, and a rewrite
// from this process would only be a chance to lose that generation's line.
func (r *routePinner) release() {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.released = true
	if !r.adopted || len(r.mine) == 0 {
		return
	}
	gone := make([]routePin, 0, len(r.mine))
	for _, p := range r.mine {
		gone = append(gone, p)
	}
	r.renounce(gone)
}

// flush rewrites this process's own lines of the ledger and carries every other
// line through as the file holds it at that moment.
//
// The file is read again on every write, because this process is not the only
// one that writes it. A later generation of
// the same slot can start while this one is still on its way out, adopt the
// ledger and add a line of its own; a rewrite from what was seen at the adopt
// would erase that line, and the claim scan that follows in renounce would then
// find nobody and take the route from under a live link.
//
// What is carried is every line under another pid, alive or not, except the ones
// named in drop. A live owner's line is its claim. A dead owner's line is the
// only record of a route nobody has collected yet, and it stays for whoever
// collects it -- the next adopt of this slot or hysteria_pins_sweep -- unless
// this call is that collection, which is what drop says. Lines under this
// process's own pid are replaced by what mine holds.
//
// A ledger that is there and cannot be read to the end leaves the previous
// reading of the other lines standing, and the file is rewritten from that.
//
// The read and the write are two steps with no lock between them, so a line
// another process adds in between is lost from the file. Its route stays in the
// table, and the line is back only when its owner next rewrites the ledger.
//
// Sorted, so that a file rewritten twice with the same content is byte-identical
// and a reader cannot see a spurious change. Map iteration order is deliberately
// randomised in Go, and this file is read by a status collector that runs at a
// short interval.
//
// A write that fails is logged and nothing more, like the write of every other
// file this client publishes. What is lost is the shell's ability to sweep after
// this process; the routes themselves are still removed on a clean exit, so the
// link keeps working.
func (r *routePinner) flush(drop []routePin) {
	self := os.Getpid()
	if onDisk, complete := scanRoutePins(r.path); complete {
		r.foreign = onDisk
	}
	carried := make([]routePin, 0, len(r.foreign))
	for _, p := range r.foreign {
		if p.PID == self || routePinListed(drop, p) {
			continue
		}
		carried = append(carried, p)
	}
	r.foreign = carried

	pins := make([]routePin, 0, len(r.mine)+len(r.foreign))
	pins = append(pins, r.foreign...)
	for _, p := range r.mine {
		pins = append(pins, p)
	}
	sort.Slice(pins, func(i, j int) bool {
		if pins[i].Dst != pins[j].Dst {
			return pins[i].Dst < pins[j].Dst
		}
		return pins[i].PID < pins[j].PID
	})
	if err := writeRoutePins(r.path, pins); err != nil {
		logger.Warn("cannot write the route pin ledger",
			zap.String("path", r.path), zap.Error(err))
	}
}

// routePinListed reports whether list holds a line for the same owner and the
// same destination as p.
func routePinListed(list []routePin, p routePin) bool {
	for _, q := range list {
		if q.PID == p.PID && q.Dst == p.Dst {
			return true
		}
	}
	return false
}

// notifyRoutePinHangup adds SIGHUP to the signals delivered on c, and only when
// this process is asked to pin its server.
//
// A hang-up ends a process that has no handler for it without running a deferred
// function or a fatal hook, which leaves the pin for the sweep. A process that
// owns a route treats it as the request to stop that it is. Without the ledger
// path in the environment nothing is registered and the signal keeps the
// disposition the process was started with, so a client started with SIGHUP
// ignored stays that way.
func notifyRoutePinHangup(c chan<- os.Signal) {
	if !routePinRequested() {
		return
	}
	signal.Notify(c, syscall.SIGHUP)
}

// routePinRequested reports whether the protocol handler asked this process to
// pin its server, which it does by naming the ledger in the environment.
func routePinRequested() bool {
	return os.Getenv(pppRouteEnv) != ""
}

// startRoutePinRevalidation checks the pin at each interval from the call until
// the returned function is called, and only when a pin was requested.
//
// The returned function ends the checks and waits for one that is in progress,
// so no check runs after it returns. It is safe to call more than one time. The
// caller calls it before it releases the pins, so that the release is the last
// thing that touches the routes.
func startRoutePinRevalidation(interval time.Duration) func() {
	if !routePinRequested() {
		return func() {}
	}
	stop := make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				routePins.revalidate()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-ended
	}
}

// clientConnectResult is what a connect attempt returned.
type clientConnectResult struct {
	Client client.Client
	Err    error
}

// connectUnlessSignalled runs connect and returns what it returned, unless a
// signal arrives first; the second result says which of the two happened.
//
// The config function pins the server before the handshake is sent, and with
// lazy off the handshake runs inside connect. A signal that found no handler for
// that whole time would end the process with the route installed and nothing run
// to remove it -- and a server that does not answer is exactly when the
// supervisor stops the client in mid-handshake. Waiting on both lets the caller
// return through its deferred release.
//
// The attempt is left running when a signal wins. It cannot pin anything once the
// caller has released, and the process is about to exit.
//
// Only a client that is asked to pin connects through this. A client that is
// not has no route to give back: it registers no handler before its first
// connect, and a signal during that connect ends the process.
func connectUnlessSignalled(connect func() (client.Client, error), signals <-chan os.Signal) (clientConnectResult, bool) {
	done := make(chan clientConnectResult, 1)
	go func() {
		c, err := connect()
		done <- clientConnectResult{Client: c, Err: err}
	}()
	select {
	case r := <-done:
		return r, true
	case <-signals:
		return clientConnectResult{}, false
	}
}

// holdRestartUnlessSignalled hands the exit signals back to the runtime and then
// holds the restart floor, unless one of them has already arrived.
//
// For a caller that is about to end in logger.Fatal with its signals still
// routed to a channel nobody will read again. Left that way, a request to stop
// that arrives during the hold is ignored for the length of it. One that is
// already buffered means a shutdown is in progress and nothing is going to
// restart this process, which is when holding is pure delay.
func holdRestartUnlessSignalled(signals chan os.Signal) {
	signal.Stop(signals)
	select {
	case <-signals:
	default:
		holdPPPRestart()
	}
}
