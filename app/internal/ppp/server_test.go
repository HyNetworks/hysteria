package ppp

import (
	"testing"

	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestSessionLinkMRU(t *testing.T) {
	tests := []struct {
		name     string
		server   Server
		pathMRU  int
		fragment bool
		want     int
	}{
		{
			name:    "spawn mode, wide path",
			server:  Server{},
			pathMRU: 1390, fragment: true,
			want: 1390,
		},
		{
			name:    "spawn mode, narrow path, both ends reassemble",
			server:  Server{},
			pathMRU: 1239, fragment: true,
			want: pppbridge.MinIPv6LinkMRU,
		},
		{
			name:    "spawn mode, narrow path, no agreement",
			server:  Server{},
			pathMRU: 1239, fragment: false,
			want: 1239,
		},
		{
			name:    "no figure from the server stays unknown",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 0, fragment: true,
			want: 0,
		},
		{
			name:    "nospawn, narrow path, both ends reassemble",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 1239, fragment: true,
			want: pppbridge.MinIPv6LinkMRU,
		},
		{
			name:    "nospawn, narrow path, no agreement",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 1239, fragment: false,
			want: 1239,
		},
		{
			name:    "nospawn, the raised figure is capped at the configured MRU",
			server:  Server{NoSpawn: true, LinkMRU: 1200},
			pathMRU: 1200, fragment: true,
			want: 1200,
		},
		{
			name:    "nospawn, a server figure above the configured MRU is capped",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 1500, fragment: false,
			want: 1390,
		},
		{
			name:    "nospawn without a configured MRU has nothing to cap at",
			server:  Server{NoSpawn: true},
			pathMRU: 1239, fragment: true,
			want: pppbridge.MinIPv6LinkMRU,
		},
		{
			name:    "spawn mode never caps, LinkMRU is a nospawn figure",
			server:  Server{LinkMRU: 1200},
			pathMRU: 1239, fragment: true,
			want: pppbridge.MinIPv6LinkMRU,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.server.sessionLinkMRU(tt.pathMRU, tt.fragment))
		})
	}
}

// sessionUpCall is one call of Server.OnSessionUp.
type sessionUpCall struct {
	linkMRU, pathMRU int
}

// The answer of the server decides four things at once: the figure pppd gets,
// whether this side splits frames, and the two figures that leave the process.
// Every argument on the way is an int or a bool, so only the values tell a
// right assignment from a wrong one. The cases with the agreement on a narrow
// path have a different value in every place.
func TestSessionUp(t *testing.T) {
	const (
		noWarning       = ""
		warnsFragments  = "larger frames are sent as fragments"
		warnsDrops      = "large frames will be dropped until it is lowered"
		warnsNoFigure   = "server did not report a PPP MTU"
		negotiatedEntry = "PPP link MTU negotiated"
	)
	tests := []struct {
		name     string
		server   Server
		pathMRU  int
		fragment bool

		wantLinkMRU  int
		wantSplits   bool
		wantUp       sessionUpCall
		wantWarning  string
		wantNoFigure bool
	}{
		{
			name:    "spawn, narrow path, both ends reassemble",
			server:  Server{},
			pathMRU: 1239, fragment: true,
			wantLinkMRU: 1286, wantSplits: true,
			wantUp:      sessionUpCall{linkMRU: 1286, pathMRU: 1239},
			wantWarning: noWarning,
		},
		{
			name:    "spawn, narrow path, no agreement",
			server:  Server{},
			pathMRU: 1239, fragment: false,
			wantLinkMRU: 1239, wantSplits: false,
			wantUp:      sessionUpCall{linkMRU: 1239, pathMRU: 1239},
			wantWarning: noWarning,
		},
		{
			name:    "spawn, wide path, both ends reassemble",
			server:  Server{},
			pathMRU: 1390, fragment: true,
			wantLinkMRU: 1390, wantSplits: true,
			wantUp:      sessionUpCall{linkMRU: 1390, pathMRU: 1390},
			wantWarning: noWarning,
		},
		{
			name:    "spawn, the server reported no figure",
			server:  Server{FallbackMRU: 1400},
			pathMRU: 0, fragment: true,
			wantLinkMRU: 0, wantSplits: true,
			wantUp:      sessionUpCall{linkMRU: 0, pathMRU: 0},
			wantWarning: warnsNoFigure, wantNoFigure: true,
		},
		{
			name:    "nospawn, narrow path, both ends reassemble",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 1239, fragment: true,
			wantLinkMRU: 1286, wantSplits: true,
			wantUp:      sessionUpCall{linkMRU: 1286, pathMRU: 1239},
			wantWarning: warnsFragments,
		},
		{
			name:    "nospawn, narrow path, no agreement",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 1239, fragment: false,
			wantLinkMRU: 1239, wantSplits: false,
			wantUp:      sessionUpCall{linkMRU: 1239, pathMRU: 1239},
			wantWarning: warnsDrops,
		},
		{
			name:    "nospawn, the raised figure is capped at the configured MRU",
			server:  Server{NoSpawn: true, LinkMRU: 1280},
			pathMRU: 1239, fragment: true,
			wantLinkMRU: 1280, wantSplits: true,
			wantUp:      sessionUpCall{linkMRU: 1280, pathMRU: 1239},
			wantWarning: warnsFragments,
		},
		{
			name:    "nospawn, the path carries the configured MRU",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 1390, fragment: true,
			wantLinkMRU: 1390, wantSplits: true,
			wantUp:      sessionUpCall{linkMRU: 1390, pathMRU: 1390},
			wantWarning: noWarning,
		},
		{
			name:    "nospawn, the server reported no figure",
			server:  Server{NoSpawn: true, LinkMRU: 1390},
			pathMRU: 0, fragment: false,
			wantLinkMRU: 0, wantSplits: false,
			wantUp:      sessionUpCall{linkMRU: 0, pathMRU: 0},
			wantWarning: warnsNoFigure, wantNoFigure: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core, logs := observer.New(zap.InfoLevel)
			var calls []sessionUpCall
			s := tt.server
			s.Logger = zap.New(core)
			s.OnSessionUp = func(linkMRU, pathMRU int) {
				calls = append(calls, sessionUpCall{linkMRU: linkMRU, pathMRU: pathMRU})
			}

			linkMRU, splits := s.sessionUp(tt.pathMRU, tt.fragment)

			assert.Equal(t, tt.wantLinkMRU, linkMRU, "the figure for pppd")
			assert.Equal(t, tt.wantSplits, splits, "whether the peer reassembles")
			assert.Equal(t, []sessionUpCall{tt.wantUp}, calls, "OnSessionUp is called once, link figure first")

			negotiated := logs.FilterMessage(negotiatedEntry).All()
			if tt.wantNoFigure {
				assert.Empty(t, negotiated, "an unknown figure is not logged as a negotiated one")
			} else {
				require.Len(t, negotiated, 1)
				fields := negotiated[0].ContextMap()
				assert.Equal(t, int64(tt.wantLinkMRU), fields["mtu"])
				assert.Equal(t, int64(tt.pathMRU), fields["pathMTU"])
				assert.Equal(t, tt.fragment, fields["fragment"])
			}

			warnings := logs.FilterLevelExact(zap.WarnLevel).All()
			if tt.wantWarning == noWarning {
				assert.Empty(t, warnings)
				return
			}
			require.Len(t, warnings, 1)
			assert.Contains(t, warnings[0].Message, tt.wantWarning)
		})
	}
}

func TestSessionUpWithoutACallback(t *testing.T) {
	s := Server{Logger: zap.NewNop(), NoSpawn: true, LinkMRU: 1390}

	linkMRU, splits := s.sessionUp(1239, true)

	assert.Equal(t, pppbridge.MinIPv6LinkMRU, linkMRU)
	assert.True(t, splits)
}

// The Bridge is where a child gets its environment, and the entries of PPPDEnv
// hold what must not be in an argument. They reach the Bridge as they are, in
// spawn mode and in every other field combination, and are in no argument.
func TestNewBridgeCarriesTheEnvironmentOfTheChild(t *testing.T) {
	logger := zap.NewNop()
	counters := new(pppbridge.Counters)
	env := []string{"PPP_SSTP_AUTH=hunter2"}
	args := []string{"listen", "127.0.0.1:8443", "password-env", "PPP_SSTP_AUTH", "server-route", "198.51.100.1"}
	s := &Server{
		Logger:   logger,
		PPPDPath: "/opt/ppp-sstp",
		PPPDArgs: []string{"listen", "127.0.0.1:8443", "password-env", "PPP_SSTP_AUTH"},
		PPPDEnv:  env,
		Counters: counters,
	}

	reassembles := false
	b := s.newBridge(args, func() bool { return reassembles })

	assert.Equal(t, env, b.Env, "the entries reach the Bridge as they are")
	assert.Equal(t, args, b.PPPDArgs, "the arguments are the ones of this run, not the configured ones")
	for _, arg := range b.PPPDArgs {
		assert.NotContains(t, arg, "hunter2", "the password is in no argument")
	}
	assert.Equal(t, "/opt/ppp-sstp", b.PPPDPath)
	assert.Same(t, logger, b.Logger)
	assert.Same(t, counters, b.Counters)
	assert.False(t, b.NoSpawn)
	assert.False(t, b.MTUFixed, "in spawn mode a rebuild can ask for a smaller MTU")
	assert.True(t, b.ReadReason, "the client reads the reason the server gives for the end of a session")
	assert.False(t, b.Sudo, "sudo does not pass the environment on")
	assert.Nil(t, b.PPPDArgsFn, "the caller sets the argument builder")

	require.NotNil(t, b.PeerReassembles)
	assert.False(t, b.PeerReassembles())
	reassembles = true
	assert.True(t, b.PeerReassembles(), "the answer is read when the Bridge asks, after the dial")
}

func TestNewBridgeWithoutAnEnvironment(t *testing.T) {
	s := &Server{Logger: zap.NewNop(), PPPDPath: "pppd", PPPDArgs: []string{"nodetach"}}
	b := s.newBridge(s.PPPDArgs, func() bool { return false })
	assert.Empty(t, b.Env, "a pppd child gets no entry")
	assert.Equal(t, []string{"nodetach"}, b.PPPDArgs)
}

func TestNewBridgeInNoSpawn(t *testing.T) {
	s := &Server{Logger: zap.NewNop(), NoSpawn: true, LinkMRU: 1390}
	b := s.newBridge(nil, func() bool { return true })
	assert.True(t, b.NoSpawn)
	assert.True(t, b.MTUFixed, "pppd fixed its MRU before this process existed")
	assert.True(t, b.ReadReason)
	assert.Empty(t, b.PPPDPath)
	assert.Empty(t, b.PPPDArgs)
	assert.Empty(t, b.Env)
}
