package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// The client's pppd command line.
//
// This decides the MTU the link is brought up at, and on OpenWrt it decides
// whether a pppd is spawned at all -- netifd owns the process there and the
// client is its child. Getting either wrong produces an interface that comes up
// and then does not pass full-size traffic, which is the hardest kind of fault
// for a subscriber to describe.

// argValue returns the value following flag, which is how pppd's command line is
// shaped: "mtu 1396", not "--mtu=1396".
func argValue(t *testing.T, args []string, flag string) string {
	t.Helper()
	for i, a := range args {
		if a == flag {
			require.Less(t, i+1, len(args), "%s has no value after it", flag)
			return args[i+1]
		}
	}
	t.Fatalf("%s is not in %v", flag, args)
	return ""
}

func argInt(t *testing.T, args []string, flag string) int {
	t.Helper()
	n, err := strconv.Atoi(argValue(t, args, flag))
	require.NoError(t, err)
	return n
}

func testRemote() net.Addr { return &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 443} }

// nospawn is the OpenWrt case: netifd's pppd runs the client over its pty, so
// there is no command line to build at all.
func TestClientPPPNoSpawnBuildsNoCommand(t *testing.T) {
	inv, err := clientPPPDInvocation(pppConfig{Mode: "NoSpawn"}, testRemote(), false)
	require.NoError(t, err)
	assert.True(t, inv.noSpawn)
	assert.Empty(t, inv.path)
	assert.Empty(t, inv.args)
}

// nospawn hands the link to a pppd this process does not own, and SSTP works by
// spawning one. Asking for both is a configuration that cannot be satisfied.
func TestClientPPPNoSpawnRefusesSSTP(t *testing.T) {
	_, err := clientPPPDInvocation(pppConfig{Mode: "nospawn", SSTP: &pppSSTPConfig{}}, testRemote(), false)
	assert.Equal(t, "ppp.mode", fieldOf(t, err))
}

func TestClientPPPRejectsAnUnknownMode(t *testing.T) {
	_, err := clientPPPDInvocation(pppConfig{Mode: "l2tp"}, testRemote(), false)
	assert.Equal(t, "ppp.mode", fieldOf(t, err))
}

// The default command line is what nearly every client runs. LCP echo is the
// only thing that notices a link which is nominally up but silently dropping
// frames, so its absence would be a real regression rather than a cosmetic one.
func TestClientPPPDefaultCommandLine(t *testing.T) {
	inv, err := clientPPPDInvocation(pppConfig{}, testRemote(), false)
	require.NoError(t, err)
	assert.False(t, inv.noSpawn)
	assert.Equal(t, "pppd", inv.path)
	assert.False(t, inv.serverRoute, "without SSTP there is no server route to add")

	for _, want := range []string{
		"nodetach", "local", "+ipv6", "multilink",
		"lcp-echo-interval", "lcp-echo-failure", "lcp-echo-adaptive",
	} {
		assert.Contains(t, inv.args, want)
	}

	// The two size arguments are deliberately absent here. They depend on what
	// the session turns out to carry, and pppd reads them once at startup, so
	// they are applied to the child rather than decided in advance.
	assert.NotContains(t, inv.args, "mtu")
	assert.NotContains(t, inv.args, "mru")

	// What is fixed here is their shape: the MTU is the link ceiling less the
	// multilink header, the MRU is the ceiling itself, because what arrives is
	// not bundled.
	require.NotNil(t, inv.mtuArgsFn)
	sized := inv.mtuArgsFn(1400)
	assert.Equal(t, 1400, argInt(t, sized, "mru"))
	assert.Equal(t, 1400-pppbridge.MLPPPOverhead, argInt(t, sized, "mtu"),
		"multilink costs six octets on the way out and none on the way in")

	// With no negotiated figure the link falls back to exactly the estimate it
	// used to run on unconditionally.
	assert.Equal(t, pppbridge.AutoPPPMTU(pppbridge.MTUParams{RemoteAddr: testRemote()}), inv.fallbackMRU)
}

// An operator's explicit mtu is used for both directions verbatim: they have
// measured something the calculation cannot see, and second-guessing it would
// make the setting useless.
func TestClientPPPHonoursAnExplicitMTU(t *testing.T) {
	inv, err := clientPPPDInvocation(pppConfig{MTU: 1300}, testRemote(), false)
	require.NoError(t, err)
	assert.Equal(t, "1300", argValue(t, inv.args, "mtu"))
	assert.Equal(t, "1300", argValue(t, inv.args, "mru"))
	assert.Nil(t, inv.mtuArgsFn,
		"a number the operator chose is not one the session gets to move")
}

// Salamander costs 8 octets on every packet, and whether the client is using it
// has to reach the MTU calculation -- a regression that dropped the flag would
// be invisible until a subscriber on a narrow path could not pass full-size
// traffic.
//
// The two sizes can come out equal: on a path wide enough that quic-go's own
// 1452-octet packet cap binds first, there is nothing for the 8 octets to take
// from. So this pins the value against the calculation rather than asserting one
// is smaller, which would only hold on some hosts.
func TestClientPPPChargesForSalamander(t *testing.T) {
	for _, salamander := range []bool{false, true} {
		inv, err := clientPPPDInvocation(pppConfig{}, testRemote(), salamander)
		require.NoError(t, err)
		assert.Equal(t,
			pppbridge.AutoPPPMTU(pppbridge.MTUParams{RemoteAddr: testRemote(), Salamander: salamander}),
			inv.fallbackMRU,
			"salamander=%v must reach the MTU calculation", salamander)
	}
}

// A caller that supplies its own arguments gets them untouched -- no MTU is
// computed and nothing is appended.
func TestClientPPPLeavesSuppliedArgumentsAlone(t *testing.T) {
	given := []string{"nodetach", "debug", "mtu", "1000"}
	inv, err := clientPPPDInvocation(pppConfig{PPPDArgs: given, PPPDPath: "/opt/pppd"}, testRemote(), false)
	require.NoError(t, err)
	assert.Equal(t, given, inv.args)
	assert.Equal(t, "/opt/pppd", inv.path)
	assert.Nil(t, inv.mtuArgsFn,
		"nothing is appended to arguments the caller wrote, including a better MTU")
}

// ---------------------------------------------------------------------------
// SSTP
// ---------------------------------------------------------------------------

// With SSTP the local pppd is replaced by ppp-sstp, its own arguments come
// first, and the server's address is routed around the tunnel by default --
// otherwise the tunnel's own packets would be routed into it.
func TestClientPPPSSTPCommandLine(t *testing.T) {
	prev := logLevel
	logLevel = "debug"
	t.Cleanup(func() { logLevel = prev })

	inv, err := clientPPPDInvocation(pppConfig{SSTP: &pppSSTPConfig{}}, testRemote(), false)
	require.NoError(t, err)
	assert.Equal(t, "ppp-sstp", inv.path)
	assert.True(t, inv.serverRoute, "the server's address must not be routed into the tunnel")

	assert.Equal(t, "debug", argValue(t, inv.args, "-l"),
		"the SSTP helper inherits the client's log level unless told otherwise")
	assert.Equal(t, "127.0.0.1:8443", argValue(t, inv.args, "listen"))
	assert.Equal(t, []string{"-l", "debug", "listen", "127.0.0.1:8443"}, inv.args[:4],
		"ppp-sstp's own arguments come before pppd's")

	// SSTP is a single link, not a bundle, so both directions get the ceiling.
	require.NotNil(t, inv.mtuArgsFn)
	sized := inv.mtuArgsFn(1400)
	assert.Equal(t, "1400", argValue(t, sized, "mru"))
	assert.Equal(t, "1400", argValue(t, sized, "mtu"))
}

func TestClientPPPSSTPPassesEveryConfiguredOption(t *testing.T) {
	clamp := 1360
	no := false
	inv, err := clientPPPDInvocation(pppConfig{SSTP: &pppSSTPConfig{
		BinaryPath:  "/opt/ppp-sstp",
		Listen:      "0.0.0.0:8443",
		CertDir:     "/etc/sstp",
		Endpoint:    "vpn.example.net",
		User:        "alice",
		Password:    "hunter2",
		MSSClamp:    &clamp,
		ServerRoute: &no,
		LogLevel:    "warn",
	}}, testRemote(), false)
	require.NoError(t, err)

	assert.Equal(t, "/opt/ppp-sstp", inv.path)
	assert.False(t, inv.serverRoute, "an explicit false must be honoured, not treated as unset")
	assert.Equal(t, "warn", argValue(t, inv.args, "-l"))
	assert.Equal(t, "0.0.0.0:8443", argValue(t, inv.args, "listen"))
	assert.Equal(t, "/etc/sstp", argValue(t, inv.args, "cert-dir"))
	assert.Equal(t, "vpn.example.net", argValue(t, inv.args, "endpoint"))
	assert.Equal(t, "alice", argValue(t, inv.args, "user"))
	assert.Equal(t, "1360", argValue(t, inv.args, "mss-clamp"))

	assert.Equal(t, "PPP_SSTP_AUTH", argValue(t, inv.args, "password-env"),
		"the helper is told which variable holds the password")
	assert.Equal(t, []string{"PPP_SSTP_AUTH=hunter2"}, inv.env,
		"and the password itself is in the environment of the child")
	assert.NotContains(t, inv.args, "password", "the argument form is never used")
	for _, arg := range inv.args {
		assert.NotContains(t, arg, "hunter2", "the password is in no argument")
	}
}

// Without a password the helper gets neither the argument nor the variable: an
// empty variable would be a password of its own, the empty one.
func TestClientPPPSSTPWithoutAPasswordSetsNoVariable(t *testing.T) {
	inv, err := clientPPPDInvocation(pppConfig{SSTP: &pppSSTPConfig{User: "alice"}}, testRemote(), false)
	require.NoError(t, err)
	assert.Equal(t, "alice", argValue(t, inv.args, "user"))
	assert.NotContains(t, inv.args, "password-env")
	assert.NotContains(t, inv.args, "password")
	assert.Empty(t, inv.env)

	plain, err := clientPPPDInvocation(pppConfig{}, testRemote(), false)
	require.NoError(t, err)
	assert.Empty(t, plain.env, "a pppd child gets no entry at all")
}

// The field of a configuration error about the helper is the one that decided
// which program runs.
func TestClientPPPSSTPNamesTheFieldThatChoseTheProgram(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config pppConfig
		want   string
	}{
		{"the built-in default", pppConfig{SSTP: &pppSSTPConfig{}}, "ppp.sstp.binaryPath"},
		{"the SSTP binary path", pppConfig{SSTP: &pppSSTPConfig{BinaryPath: "/opt/ppp-sstp"}}, "ppp.sstp.binaryPath"},
		{"an explicit pppdPath", pppConfig{PPPDPath: "/opt/wrapper", SSTP: &pppSSTPConfig{}}, "ppp.pppdPath"},
		{"no SSTP", pppConfig{}, "ppp.pppdPath"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := clientPPPDInvocation(tc.config, testRemote(), false)
			require.NoError(t, err)
			assert.Equal(t, tc.want, inv.pathField)
		})
	}
}

// An MSS clamp of zero is "off", which is a different instruction from "decide
// for me" -- so it has to reach the helper rather than being dropped as a zero
// value.
func TestClientPPPSSTPPassesAZeroMSSClamp(t *testing.T) {
	off := 0
	args, env := buildSSTPArgs(&pppSSTPConfig{MSSClamp: &off})
	assert.Equal(t, "0", argValue(t, args, "mss-clamp"))
	assert.Empty(t, env)

	auto, env := buildSSTPArgs(&pppSSTPConfig{})
	assert.NotContains(t, auto, "mss-clamp", "nil means the helper chooses")
	assert.Empty(t, env)
}

// startLine writes the start-up line of an invocation through a logger and
// returns its fields as text, the way a reader of the log has them.
func startLine(t *testing.T, inv pppdInvocation) (args, all string) {
	t.Helper()
	core, logs := observer.New(zap.InfoLevel)
	zap.New(core).Info("PPP mode starting", pppStartFields(inv, 0)...)
	require.Equal(t, 1, logs.Len())
	fields := logs.All()[0].ContextMap()
	require.Contains(t, fields, "pppdArgs")
	return fmt.Sprint(fields["pppdArgs"]), fmt.Sprint(fields)
}

// ppp.pppdArgs is the operator's, and a password is a thing an operator puts
// there. The start-up line hides it; the child is still started with it.
func TestPPPStartFieldsHideAPasswordInOperatorArguments(t *testing.T) {
	given := []string{"nodetach", "user", "alice", "password", "hunter2", "mtu", "1400"}
	inv, err := clientPPPDInvocation(pppConfig{PPPDArgs: given}, testRemote(), false)
	require.NoError(t, err)

	args, all := startLine(t, inv)
	assert.Equal(t, "[nodetach user alice password <redacted> mtu 1400]", args)
	assert.NotContains(t, all, "hunter2")
	assert.Equal(t, []string{"nodetach", "user", "alice", "password", "hunter2", "mtu", "1400"}, inv.args,
		"the arguments for the child are not redacted")
}

// The SSTP password is in the environment of the child, and the environment is
// not in the start-up line at all.
func TestPPPStartFieldsNeverHoldTheSSTPPassword(t *testing.T) {
	inv, err := clientPPPDInvocation(pppConfig{SSTP: &pppSSTPConfig{
		User:     "alice",
		Password: "hunter2",
	}}, testRemote(), false)
	require.NoError(t, err)
	require.NotEmpty(t, inv.env)

	args, all := startLine(t, inv)
	assert.NotContains(t, all, "hunter2")
	assert.Contains(t, args, "user alice password-env <redacted>")
}

// The start-up line hides the one word after password-env, which is the name of
// the variable, and shows every argument that follows it. A line that hid more
// would be wrong about what the child is started with.
func TestPPPStartFieldsShowEveryArgumentThatIsNotASecret(t *testing.T) {
	clamp := 1360
	for _, tc := range []struct {
		name   string
		config pppConfig
		want   string
	}{
		{
			name: "with an MSS clamp",
			config: pppConfig{MTU: 1400, SSTP: &pppSSTPConfig{
				LogLevel: "warn",
				CertDir:  "/etc/sstp",
				User:     "alice",
				Password: "hunter2",
				MSSClamp: &clamp,
			}},
			want: "[-l warn listen 127.0.0.1:8443 cert-dir /etc/sstp user alice password-env <redacted> mss-clamp 1360 " +
				"nodetach local +ipv6 multilink lcp-echo-interval 5 lcp-echo-failure 3 lcp-echo-adaptive mtu 1400 mru 1400]",
		},
		{
			name: "the pppd arguments follow the variable name directly",
			config: pppConfig{MTU: 1400, SSTP: &pppSSTPConfig{
				LogLevel: "warn",
				User:     "alice",
				Password: "hunter2",
			}},
			want: "[-l warn listen 127.0.0.1:8443 user alice password-env <redacted> " +
				"nodetach local +ipv6 multilink lcp-echo-interval 5 lcp-echo-failure 3 lcp-echo-adaptive mtu 1400 mru 1400]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := clientPPPDInvocation(tc.config, testRemote(), false)
			require.NoError(t, err)

			args, all := startLine(t, inv)
			assert.Equal(t, tc.want, args)
			assert.NotContains(t, all, "hunter2")
			assert.Equal(t, 1, strings.Count(args, "<redacted>"), "one word is hidden, the name of the variable")
		})
	}
}

// pppClientStub is a client.Client that is only held, never used.
type pppClientStub struct{}

func (pppClientStub) TCP(string) (net.Conn, error)          { return nil, errors.New("not used") }
func (pppClientStub) UDP() (client.HyUDPConn, error)        { return nil, errors.New("not used") }
func (pppClientStub) PPP(int, int) (*client.PPPConn, error) { return nil, errors.New("not used") }
func (pppClientStub) RemoteAddr() net.Addr                  { return testRemote() }
func (pppClientStub) Close() error                          { return nil }

// The SSTP password leaves this process in one place, the environment of the
// child. The Server that spawns the child gets exactly the entries of the
// invocation, and the start-up line that is written on the way holds none.
func TestNewSpawnPPPServerCarriesTheEnvironmentOfTheInvocation(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	prev := logger
	logger = zap.New(core)
	t.Cleanup(func() { logger = prev })

	helper := fakeSSTPHelper(t, `printf 'password-env\n'`)
	inv, err := clientPPPDInvocation(pppConfig{
		DataStreams: 2,
		SSTP:        &pppSSTPConfig{BinaryPath: helper, User: "alice", Password: "hunter2"},
	}, testRemote(), false)
	require.NoError(t, err)
	require.Equal(t, []string{"PPP_SSTP_AUTH=hunter2"}, inv.env)

	hy := pppClientStub{}
	s, err := newSpawnPPPServer(inv, hy, 2)
	require.NoError(t, err)
	require.NotNil(t, s)

	assert.Equal(t, inv.env, s.PPPDEnv, "the entries of the invocation reach the Server")
	assert.Equal(t, helper, s.PPPDPath)
	assert.Equal(t, inv.args, s.PPPDArgs)
	assert.Equal(t, hy, s.HyClient)
	assert.Equal(t, 2, s.DataStreams)
	assert.True(t, s.ServerRoute)
	assert.False(t, s.NoSpawn)
	assert.NotNil(t, s.MTUArgs)
	assert.Equal(t, inv.fallbackMRU, s.FallbackMRU)
	for _, arg := range s.PPPDArgs {
		assert.NotContains(t, arg, "hunter2", "the password is in no argument")
	}

	starting := logs.FilterMessage("PPP mode starting").All()
	require.Len(t, starting, 1)
	for _, entry := range logs.All() {
		assert.NotContains(t, entry.Message+" "+fmt.Sprint(entry.ContextMap()), "hunter2",
			"entry %q holds the password", entry.Message)
	}
}

// A helper that does not read its password from the environment stops the
// client before a Server exists, and so before anything is spawned or logged as
// starting.
func TestNewSpawnPPPServerRefusesAHelperWithoutTheCapability(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	prev := logger
	logger = zap.New(core)
	t.Cleanup(func() { logger = prev })

	helper := fakeSSTPHelper(t, `printf 'route-metric\n'`)
	inv, err := clientPPPDInvocation(pppConfig{
		SSTP: &pppSSTPConfig{BinaryPath: helper, User: "alice", Password: "hunter2"},
	}, testRemote(), false)
	require.NoError(t, err)

	s, err := newSpawnPPPServer(inv, pppClientStub{}, 0)
	assert.Nil(t, s)
	assert.Equal(t, "ppp.sstp.binaryPath", fieldOf(t, err))
	assert.ErrorContains(t, err, "does not support password-env")
	assert.Zero(t, logs.Len(), "nothing is logged as starting")
}

// Without environment entries there is no password to protect, so the program
// is not asked anything: a pppd has no capabilities query to answer.
func TestNewSpawnPPPServerAsksNothingOfAChildWithoutAPassword(t *testing.T) {
	withTestLogger(t)

	for _, tc := range []struct {
		name   string
		config pppConfig
	}{
		{"a pppd", pppConfig{PPPDPath: filepath.Join(t.TempDir(), "no-such-pppd")}},
		{"a helper without a password", pppConfig{SSTP: &pppSSTPConfig{
			BinaryPath: filepath.Join(t.TempDir(), "no-such-helper"),
			User:       "alice",
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := clientPPPDInvocation(tc.config, testRemote(), false)
			require.NoError(t, err)
			require.Empty(t, inv.env)

			s, err := newSpawnPPPServer(inv, pppClientStub{}, 0)
			require.NoError(t, err, "a program that is not there is not run for the check")
			assert.Empty(t, s.PPPDEnv)
			assert.Equal(t, inv.path, s.PPPDPath)
		})
	}
}

// fakeSSTPHelper writes a shell script that stands in for the helper and returns
// its path. The script runs body when it is given the single argument
// "capabilities", and fails for anything else.
func fakeSSTPHelper(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for the helper is a shell script")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh to run the stand-in for the helper")
	}
	path := filepath.Join(t.TempDir(), "ppp-sstp")
	script := "#!/bin/sh\nif [ \"$#\" -ne 1 ] || [ \"$1\" != capabilities ]; then exit 64; fi\n" + body + "\n"
	require.NoError(t, os.WriteFile(path, []byte(script), 0o755))
	return path
}

// A helper that lists password-env passes, whatever else it lists.
func TestCheckSSTPHelperAcceptsAHelperWithTheCapability(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"the only capability", `printf 'password-env\n'`},
		{"among others", `printf 'route-metric\npassword-env\nipv6-only\n'`},
		{"without a final line end", `printf 'password-env'`},
		{"with carriage returns", `printf 'route-metric\r\npassword-env\r\n'`},
		{"with output on standard error", `echo noise >&2; printf 'password-env\n'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.NoError(t, checkSSTPHelper(fakeSSTPHelper(t, tc.body), "ppp.sstp.binaryPath"))
		})
	}
}

// A helper without the capability stops the client before the first spawn, with
// a configuration error for the field that chose it. Such a helper would log in
// with an empty password, and the client would repeat that without end.
func TestCheckSSTPHelperRefusesAHelperWithoutTheCapability(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"it fails", `exit 1`},
		{"it prints nothing", `exit 0`},
		{"it lists other capabilities only", `printf 'route-metric\nipv6-only\n'`},
		{"a longer name", `printf 'password-env-file\n'`},
		{"the name inside a line", `printf 'no password-env here\n'`},
		{"the name and then a failure", `printf 'password-env\n'; exit 3`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSSTPHelper(fakeSSTPHelper(t, tc.body), "ppp.sstp.binaryPath")
			assert.Equal(t, "ppp.sstp.binaryPath", fieldOf(t, err))
			assert.ErrorContains(t, err, "does not support password-env")
		})
	}

	t.Run("it does not exist", func(t *testing.T) {
		err := checkSSTPHelper(filepath.Join(t.TempDir(), "no-such-helper"), "ppp.pppdPath")
		assert.Equal(t, "ppp.pppdPath", fieldOf(t, err), "the field is the one the caller names")
		assert.ErrorContains(t, err, "does not support password-env")
	})
}

// A program that does not end is not waited for past the time limit. The second
// stand-in leaves a child of its own with the standard output open, which a
// kill of the stand-in does not end: the wait for that output is bounded too.
func TestCheckSSTPHelperGivesUpOnAHelperThatDoesNotEnd(t *testing.T) {
	const (
		limit    = 200 * time.Millisecond
		tooLong  = 15 * time.Second
		sleepFor = "30"
	)
	for _, tc := range []struct {
		name string
		body string
	}{
		{"it sleeps", `exec sleep ` + sleepFor},
		{"its child sleeps", `sleep ` + sleepFor + ` & wait`},
		{"it lists the capability and then sleeps", `printf 'password-env\n'; exec sleep ` + sleepFor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := fakeSSTPHelper(t, tc.body)
			start := time.Now()
			err := checkSSTPHelperWithin(helper, "ppp.sstp.binaryPath", limit)
			elapsed := time.Since(start)

			assert.Equal(t, "ppp.sstp.binaryPath", fieldOf(t, err))
			assert.ErrorContains(t, err, "does not support password-env")
			assert.ErrorContains(t, err, "it did not end within 200ms")
			assert.GreaterOrEqual(t, elapsed, limit, "the helper gets the whole time limit")
			assert.Less(t, elapsed, tooLong, "the check does not wait for the helper to end by itself")
		})
	}
}

// A program that writes without end is stopped at the size limit, long before
// the time limit, and what it wrote is not kept. It is refused even when the
// capability is in its output: that output is not a capability list.
func TestCheckSSTPHelperStopsAHelperThatWritesWithoutEnd(t *testing.T) {
	const limit = time.Minute
	for _, tc := range []struct {
		name string
		body string
	}{
		{"lines without end", `while :; do printf 'route-metric\n'; done`},
		{"the capability without end", `while :; do printf 'password-env\n'; done`},
		{"one line without end", `while :; do printf 'xxxxxxxxxxxxxxxx'; done`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := fakeSSTPHelper(t, tc.body)
			start := time.Now()
			err := checkSSTPHelperWithin(helper, "ppp.sstp.binaryPath", limit)
			elapsed := time.Since(start)

			assert.Equal(t, "ppp.sstp.binaryPath", fieldOf(t, err))
			assert.ErrorContains(t, err, "does not support password-env")
			assert.ErrorIs(t, err, errSSTPCapabilitiesTooLong)
			assert.Less(t, elapsed, limit/2, "the helper is stopped at the size limit, not at the time limit")
		})
	}
}

// The output of the query is kept up to the size limit and not one octet over
// it, and the write that would pass the limit stops the helper.
func TestSSTPCapabilityOutputIsBounded(t *testing.T) {
	stopped := 0
	out := &sstpCapabilityOutput{stop: func() { stopped++ }}

	n, err := out.Write(bytes.Repeat([]byte{'a'}, sstpCapabilitiesMaxOutput-1))
	require.NoError(t, err)
	assert.Equal(t, sstpCapabilitiesMaxOutput-1, n)
	n, err = out.Write([]byte{'b'})
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.False(t, out.tooLong, "a list of exactly the limit is accepted")
	assert.Zero(t, stopped)

	n, err = out.Write([]byte{'c'})
	require.ErrorIs(t, err, errSSTPCapabilitiesTooLong)
	assert.Zero(t, n)
	assert.True(t, out.tooLong)
	assert.Equal(t, 1, stopped, "the helper is stopped")
	assert.Len(t, out.data, sstpCapabilitiesMaxOutput, "nothing past the limit is kept")
}

// The path is only defaulted; an explicit pppdPath wins over the SSTP binary
// path, because that is the more specific instruction.
func TestClientPPPSSTPPathPrecedence(t *testing.T) {
	inv, err := clientPPPDInvocation(pppConfig{
		PPPDPath: "/usr/local/bin/sstp-wrapper",
		SSTP:     &pppSSTPConfig{BinaryPath: "/opt/ppp-sstp"},
	}, testRemote(), false)
	require.NoError(t, err)
	assert.Equal(t, "/usr/local/bin/sstp-wrapper", inv.path)
}
