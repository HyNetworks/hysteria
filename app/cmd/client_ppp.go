package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/apernet/hysteria/app/v2/internal/ppp"
	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"github.com/apernet/hysteria/extras/v2/ppplog"
)

const (
	// sstpPasswordEnv is the environment variable that carries the SSTP password
	// to the helper. The helper is given this name with its password-env
	// argument and never the password itself: the argument list of a process is
	// readable by every local user, and its environment is not.
	//
	// The name has no word that ppplog.RedactArgs reads as the name of a secret.
	// The start-up line thus hides the name, as the value of password-env, and
	// shows every argument after it.
	sstpPasswordEnv = "PPP_SSTP_AUTH"

	// sstpPasswordEnvArg is the helper argument that names the variable, and
	// also the name under which the helper lists that feature.
	sstpPasswordEnvArg = "password-env"

	// sstpCapabilitiesCommand is the single argument that makes the helper print
	// its optional features, one name on each line, and exit with status 0.
	sstpCapabilitiesCommand = "capabilities"

	// sstpCapabilitiesTimeout bounds the wait for that list.
	sstpCapabilitiesTimeout = 5 * time.Second

	// sstpCapabilitiesWaitDelay is the time the helper gets, after it was killed
	// at the end of the wait, to release its standard output. It bounds the wait
	// for a helper whose own child keeps that output open.
	sstpCapabilitiesWaitDelay = time.Second

	// sstpCapabilitiesMaxOutput bounds the size of that list in octets. A helper
	// that prints more is not answering the query.
	sstpCapabilitiesMaxOutput = 4096
)

// errSSTPCapabilitiesTooLong reports that the helper printed more than
// sstpCapabilitiesMaxOutput octets in answer to the capabilities query.
var errSSTPCapabilitiesTooLong = fmt.Errorf("it printed more than %d octets", sstpCapabilitiesMaxOutput)

// pppdInvocation is everything clientPPP decides before anything is spawned:
// which program to run, with what arguments, and whether to route the server's
// address around the tunnel.
//
// Separated from clientPPP because the decision is where all the branching is --
// nospawn, SSTP, an explicit MTU or a measured one -- while what follows it is a
// Serve loop that blocks until the process ends. Kept together they could only
// be checked by running a real pppd.
type pppdInvocation struct {
	path        string
	args        []string
	serverRoute bool
	noSpawn     bool

	// pathField is the configuration field that decides path, for an error
	// about the program: the field that set it, or the field that must be set
	// to replace the built-in default.
	pathField string

	// env holds NAME=value entries for the environment of the child. It carries
	// the one secret this process gives a child, the SSTP password, which is
	// for that reason in no element of args. It is never logged.
	env []string

	// mtuArgsFn builds the mtu and mru arguments for a link of the given MRU, and
	// is nil when those numbers are not ours to choose -- an operator who pinned
	// ppp.mtu or supplied ppp.pppd_args meant the numbers they wrote.
	//
	// Deferred rather than computed here because what the path carries is not
	// known until the session exists, and pppd reads its MRU once, at startup.
	// Computing it here is what this used to do, and it is why a link could be
	// told to expect frames the transport underneath it cannot carry.
	mtuArgsFn func(linkMRU int) []string

	// fallbackMRU is what mtuArgsFn is given if the server never reports a
	// negotiated MTU: the pre-connection estimate this used to use outright.
	fallbackMRU int
}

func clientPPP(config pppConfig, c client.Client, salamander bool) error {
	inv, err := clientPPPDInvocation(config, c.RemoteAddr(), salamander)
	if err != nil {
		return err
	}

	if inv.noSpawn {
		logger.Info("PPP mode starting",
			zap.String("mode", "nospawn"),
			zap.Int("dataStreams", config.DataStreams))
		// One process per server slot is what the OpenWrt handler runs, so these
		// counters describe exactly one link of the bundle. Nothing else on the
		// router can say that: the kernel keeps no per-channel figures, and a
		// member pppd never computes any.
		counters := new(pppbridge.Counters)
		bytes := newPPPCounterPublisher(counters)

		s := &ppp.Server{
			HyClient:    c,
			Logger:      logger,
			DataStreams: config.DataStreams,
			NoSpawn:     true,
			Counters:    counters,
			// Whatever started pppd chose its MRU; ppp.mtu is how it tells us. Left
			// unset the transport is measured instead, which still works -- pppd
			// simply never learns the answer -- but costs a dial's latency for
			// nothing. The netifd handler always sets it.
			LinkMRU: int(config.MTU),
			// Only in nospawn mode, which is the only mode where something outside
			// this process is trying to work out whether this server is connected
			// -- and the only mode where the MTU the session settled on has to
			// leave the process to be of any use.
			OnSessionUp: pppSessionUp(bytes, int(config.MTU)),
		}
		err := s.Serve()
		// Before the state files: those are what the collector gates on, and a
		// reader arriving between them should find the final byte count already
		// in place rather than a link reported down with a stale reading beside it.
		bytes.stop()
		writePPPStatus(err)
		writePPPStateDown(err)
		return err
	}

	s, err := newSpawnPPPServer(inv, c, config.DataStreams)
	if err != nil {
		return err
	}
	return s.Serve()
}

// newSpawnPPPServer returns the Server that runs the child of an invocation,
// and writes the start-up line.
//
// An invocation with environment entries carries the SSTP password, so the
// helper is first asked whether it reads a password from its environment, see
// checkSSTPHelper. The entries reach the child through PPPDEnv and through
// nothing else: they are in no argument and in no log field.
func newSpawnPPPServer(inv pppdInvocation, c client.Client, dataStreams int) (*ppp.Server, error) {
	if len(inv.env) > 0 {
		if err := checkSSTPHelper(inv.path, inv.pathField); err != nil {
			return nil, err
		}
	}

	logger.Info("PPP mode starting", pppStartFields(inv, dataStreams)...)

	return &ppp.Server{
		HyClient:    c,
		Logger:      logger,
		PPPDPath:    inv.path,
		PPPDArgs:    inv.args,
		PPPDEnv:     inv.env,
		DataStreams: dataStreams,
		ServerRoute: inv.serverRoute,
		MTUArgs:     inv.mtuArgsFn,
		FallbackMRU: inv.fallbackMRU,
	}, nil
}

// pppStartFields returns the fields of the start-up line for a spawned child.
//
// The arguments go through ppplog.RedactArgs, because ppp.pppdArgs is written
// by the operator and can hold a password. The environment entries are not
// among the fields at all. The list is the one this process decided on before
// the session: the server route and the MTU arguments are added to it later.
func pppStartFields(inv pppdInvocation, dataStreams int) []zap.Field {
	return []zap.Field{
		zap.String("pppdPath", inv.path),
		zap.Strings("pppdArgs", ppplog.RedactArgs(inv.args)),
		zap.Int("dataStreams", dataStreams),
		zap.Bool("serverRoute", inv.serverRoute),
	}
}

// checkSSTPHelper makes sure that the SSTP helper at path reads its password
// from the environment, and returns a configuration error for field when it
// does not.
//
// It runs the helper with the single argument "capabilities" and looks for the
// line "password-env" in what the helper prints. Other lines are other
// features and are passed over.
//
// The check is made before the first spawn because a helper without the
// feature does not fail: it ignores the two words it does not know and logs in
// with an empty password. That login is refused, a refused login is not a
// permanent error, and so the client would dial again without end, each time
// with a failed login for the real account. The password is for that reason
// never given as an argument in place of the variable.
func checkSSTPHelper(path, field string) error {
	return checkSSTPHelperWithin(path, field, sstpCapabilitiesTimeout)
}

// sstpCapabilityOutput is the standard output of the capabilities query. It
// keeps at most sstpCapabilitiesMaxOutput octets. A write that would pass that
// size fails, which ends the copy from the helper, and calls stop, which ends
// the helper: a program at the configured path that writes without end is thus
// not held in memory and not waited for.
type sstpCapabilityOutput struct {
	data    []byte
	tooLong bool
	stop    context.CancelFunc
}

func (o *sstpCapabilityOutput) Write(p []byte) (int, error) {
	if len(o.data)+len(p) > sstpCapabilitiesMaxOutput {
		o.tooLong = true
		o.stop()
		return 0, errSSTPCapabilitiesTooLong
	}
	o.data = append(o.data, p...)
	return len(p), nil
}

// checkSSTPHelperWithin is checkSSTPHelper with the wait for the helper given
// by the caller.
//
// A helper that does not end within timeout is killed, and so is one that
// prints more than sstpCapabilitiesMaxOutput octets. Both are helpers without
// the feature, as is one that fails: only a helper that ends with status 0 and
// lists the feature passes.
func checkSSTPHelperWithin(path, field string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out := &sstpCapabilityOutput{stop: cancel}
	cmd := exec.CommandContext(ctx, path, sstpCapabilitiesCommand)
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = sstpCapabilitiesWaitDelay
	unsupported := fmt.Errorf("the helper %q does not support %s; install a helper that does", path, sstpPasswordEnvArg)
	if err := cmd.Run(); err != nil {
		switch {
		case out.tooLong:
			err = errSSTPCapabilitiesTooLong
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			err = fmt.Errorf("it did not end within %s", timeout)
		}
		return configError{Field: field, Err: fmt.Errorf("%w (%q failed: %w)", unsupported, sstpCapabilitiesCommand, err)}
	}
	for line := range strings.Lines(string(out.data)) {
		if strings.TrimRight(line, "\r\n") == sstpPasswordEnvArg {
			return nil
		}
	}
	return configError{Field: field, Err: unsupported}
}

func clientPPPDInvocation(config pppConfig, remoteAddr net.Addr, salamander bool) (pppdInvocation, error) {
	noSpawn := false
	switch strings.ToLower(config.Mode) {
	case "", "local":
	case "nospawn":
		noSpawn = true
	default:
		return pppdInvocation{}, configError{Field: "ppp.mode", Err: fmt.Errorf("unsupported mode %q (must be \"local\" or \"nospawn\")", config.Mode)}
	}

	if noSpawn {
		if config.SSTP != nil {
			return pppdInvocation{}, configError{Field: "ppp.mode", Err: errors.New("nospawn mode cannot be combined with ppp.sstp")}
		}
		return pppdInvocation{noSpawn: true}, nil
	}

	pppdPath := config.PPPDPath
	pppdArgs := config.PPPDArgs
	var mtuArgsFn func(linkMRU int) []string
	var fallbackMRU int

	if len(pppdArgs) == 0 {
		// LCP echo is the only thing that notices a link which is nominally up but
		// silently dropping frames -- an MTU black hole, a stale NAT binding, a
		// middlebox eating large UDP. It travels the same transport as user data,
		// so it genuinely probes the path the data takes. Adaptive keeps it quiet
		// while traffic is flowing; 3 misses at 5s gives ~15s to detection, well
		// inside the 30s QUIC idle timeout.
		pppdArgs = []string{
			"nodetach", "local", "+ipv6", "multilink",
			"lcp-echo-interval", "5", "lcp-echo-failure", "3", "lcp-echo-adaptive",
		}
		if config.MTU > 0 {
			// An explicit operator setting is used verbatim, as it is server-side.
			s := strconv.Itoa(int(config.MTU))
			pppdArgs = append(pppdArgs, "mtu", s, "mru", s)
		} else {
			// Not appended here. These two numbers are the only ones in the
			// invocation that depend on the path, and the path has not been measured
			// yet -- there is no connection at this point. The Serve loop applies
			// them to the child it is about to spawn, once the session has settled
			// what the transport actually carries.
			sstp := config.SSTP != nil
			mtuArgsFn = func(linkMRU int) []string {
				if sstp {
					// No bundle here, so no multilink header to leave room for.
					s := strconv.Itoa(linkMRU)
					return []string{"mtu", s, "mru", s}
				}
				return []string{
					"mtu", strconv.Itoa(linkMRU - pppbridge.MLPPPOverhead),
					"mru", strconv.Itoa(linkMRU),
				}
			}
			fallbackMRU = pppbridge.AutoPPPMTU(pppbridge.MTUParams{
				RemoteAddr:  remoteAddr,
				Salamander:  salamander,
				DataStreams: config.DataStreams,
			})
		}
	}

	serverRoute := false
	pathField := "ppp.pppdPath"
	var childEnv []string
	if config.SSTP != nil {
		if config.SSTP.LogLevel == "" {
			config.SSTP.LogLevel = logLevel
		}

		if pppdPath == "" {
			pathField = "ppp.sstp.binaryPath"
			if config.SSTP.BinaryPath != "" {
				pppdPath = config.SSTP.BinaryPath
			} else {
				pppdPath = "ppp-sstp"
			}
		}

		sstpArgs, sstpEnv := buildSSTPArgs(config.SSTP)
		pppdArgs = append(sstpArgs, pppdArgs...)
		childEnv = sstpEnv

		serverRoute = true
		if config.SSTP.ServerRoute != nil {
			serverRoute = *config.SSTP.ServerRoute
		}
	} else if pppdPath == "" {
		pppdPath = "pppd"
	}

	return pppdInvocation{
		path:        pppdPath,
		pathField:   pathField,
		args:        pppdArgs,
		env:         childEnv,
		serverRoute: serverRoute,
		mtuArgsFn:   mtuArgsFn,
		fallbackMRU: fallbackMRU,
	}, nil
}

// buildSSTPArgs generates the command-line arguments for the ppp-sstp binary
// and the entries that its environment needs.
//
// A configured password is not among the arguments. They name the variable
// that holds it, with password-env, and the variable itself is in env. Without
// a password there is neither.
func buildSSTPArgs(cfg *pppSSTPConfig) (args, env []string) {
	if cfg.LogLevel != "" {
		args = append(args, "-l", cfg.LogLevel)
	}

	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:8443"
	}
	args = append(args, "listen", listen)

	if cfg.CertDir != "" {
		args = append(args, "cert-dir", cfg.CertDir)
	}
	if cfg.Endpoint != "" {
		args = append(args, "endpoint", cfg.Endpoint)
	}
	if cfg.User != "" {
		args = append(args, "user", cfg.User)
	}
	if cfg.Password != "" {
		args = append(args, sstpPasswordEnvArg, sstpPasswordEnv)
		env = append(env, sstpPasswordEnv+"="+cfg.Password)
	}
	if cfg.MSSClamp != nil {
		args = append(args, "mss-clamp", strconv.Itoa(*cfg.MSSClamp))
	}
	return args, env
}
