package pppbridge

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/ppp"
	"github.com/apernet/hysteria/extras/v2/ppplog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// What reaches a log and a process list.
//
// A relay carries PAP passwords in clear text and a handler starts a pppd whose
// arguments an operator wrote. Neither may put a credential in the log, and the
// redaction may not change what is forwarded or what the child is started with.

const (
	redactionUser     = "alice"
	redactionPassword = "hunter2"
)

func papRequestFrame(id byte) []byte {
	data := []byte{byte(len(redactionUser))}
	data = append(data, redactionUser...)
	data = append(data, byte(len(redactionPassword)))
	data = append(data, redactionPassword...)
	return buildPPPFrame(pppProtoPAP, buildLCPPacket(papAuthRequest, id, data))
}

// assertNoCredentialLogged fails when any entry holds the user name or the
// password, as text or as hexadecimal, in its message or in a field.
func assertNoCredentialLogged(t *testing.T, logs *observer.ObservedLogs) {
	t.Helper()
	for _, entry := range logs.All() {
		text := strings.ToLower(entry.Message + " " + fmt.Sprint(entry.ContextMap()))
		for _, secret := range []string{redactionUser, redactionPassword} {
			assert.NotContains(t, text, secret, "entry %q holds a credential", entry.Message)
			assert.NotContains(t, text, hex.EncodeToString([]byte(secret)),
				"entry %q holds a credential in hex", entry.Message)
		}
	}
}

func receiveData(t *testing.T, d *pairedDataIO) []byte {
	t.Helper()
	type result struct {
		frame []byte
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		frame, err := d.ReceiveData()
		ch <- result{frame, err}
	}()
	select {
	case r := <-ch:
		require.NoError(t, r.err)
		return r.frame
	case <-time.After(testTimeout):
		t.Fatal("no frame came out of the relay")
		return nil
	}
}

// A PAP request crosses the relay in each direction with debug logging on. Both
// sides get the identical octets, the log says that a frame of that size and
// protocol went by, and no entry has the password or the user name in any form.
// An LCP Configure-Request, which holds no credential, is still printed.
func TestRelayLogsNoCredentialAndForwardsEveryOctet(t *testing.T) {
	pair := newFramePair(8)
	client, server := pair.ends()
	ep := newFrameRWSpy()
	core, logs := observer.New(zap.DebugLevel)
	r := newRelay(server, ep, zap.New(core), nil)

	errCh := make(chan error, 1)
	go func() { errCh <- r.run(context.Background()) }()
	t.Cleanup(func() {
		pair.shutdown()
		ep.close()
		awaitRelayError(t, errCh)
	})

	inbound := papRequestFrame(1)
	require.NoError(t, client.SendData(append([]byte(nil), inbound...)))
	assert.Equal(t, inbound, ep.nextRawFrame(t), "transport to endpoint: the frame is forwarded as it came")

	outbound := papRequestFrame(2)
	ep.queueRaw(append([]byte(nil), outbound...))
	assert.Equal(t, outbound, receiveData(t, client), "endpoint to transport: the frame is forwarded as it came")

	configure := buildPPPFrame(pppProtoLCP, buildLCPPacket(lcpConfigRequest, 3, []byte{lcpOptMRU, 4, 0x05, 0xDC}))
	require.NoError(t, client.SendData(append([]byte(nil), configure...)))
	assert.Equal(t, configure, ep.nextRawFrame(t))

	toEndpoint := logs.FilterMessage("relay: transport -> endpoint").All()
	require.Len(t, toEndpoint, 2)
	assert.EqualValues(t, len(inbound), toEndpoint[0].ContextMap()["bytes"])
	assert.EqualValues(t, pppProtoPAP, toEndpoint[0].ContextMap()["proto"])
	assert.NotContains(t, toEndpoint[0].ContextMap(), "hex")
	assert.Equal(t, hex.EncodeToString(configure), toEndpoint[1].ContextMap()["hex"],
		"a Configure packet is still printed")

	toTransport := logs.FilterMessage("relay: endpoint -> transport").All()
	require.Len(t, toTransport, 1)
	assert.EqualValues(t, len(outbound), toTransport[0].ContextMap()["bytes"])
	assert.EqualValues(t, pppProtoPAP, toTransport[0].ContextMap()["proto"])
	assert.NotContains(t, toTransport[0].ContextMap(), "hex")

	assertNoCredentialLogged(t, logs)
}

// The server logs the arguments it starts pppd with, and an operator can put a
// password among them. The log line hides it; the child still gets it.
func TestServerHandlerLogsRedactedArgumentsAndStartsTheChildWithTheRealOnes(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	h := &ServerPPPHandler{
		PPPDPath: filepath.Join(t.TempDir(), "no-such-pppd"),
		PPPDArgs: []string{"user", redactionUser, "password", redactionPassword},
		Logger:   zap.New(core),
	}

	pair := newFramePair(4)
	_, serverData := pair.ends()
	rawCtl, serverCtl := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.HandlePPP(serverCtl, testParams(),
			func() (ppp.PPPDataIO, error) { return serverData, nil },
			testAddr(), "subscriber-1")
	}()
	t.Cleanup(func() {
		pair.shutdown()
		_ = rawCtl.Close()
	})

	require.NoError(t, rawCtl.SetReadDeadline(time.Now().Add(testTimeout)))
	ok, _, _, _, err := readPPPResponse(rawCtl)
	require.NoError(t, err)
	require.True(t, ok)
	go func() { _, _ = io.Copy(io.Discard, rawCtl) }()
	require.NoError(t, rawCtl.SetReadDeadline(time.Now().Add(5*testTimeout)))
	select {
	case <-done:
	case <-time.After(5 * testTimeout):
		t.Fatal("HandlePPP did not return after its child could not be started")
	}

	spawning := logs.FilterMessage("PPP spawning pppd").All()
	require.Len(t, spawning, 1)
	assert.Equal(t,
		[]string{"user", redactionUser, "password", ppplog.Redacted, "remotename", "subscriber-1"},
		fieldStrings(t, spawning[0], "pppdArgs"))
	for _, entry := range logs.All() {
		assert.NotContains(t, entry.Message+" "+fmt.Sprint(entry.ContextMap()), redactionPassword,
			"entry %q holds the password", entry.Message)
	}

	args, _ := h.buildPPPDArgs("", "", "subscriber-1", testAddr(), 0, 0)
	assert.Equal(t,
		[]string{"user", redactionUser, "password", redactionPassword, "remotename", "subscriber-1"},
		args, "the arguments for the child are not redacted")
}

func TestChildEnv(t *testing.T) {
	const entry = "PPPBRIDGE_TEST_SECRET=" + redactionPassword

	env, err := (&Bridge{}).childEnv()
	require.NoError(t, err)
	assert.Nil(t, env, "without entries the child inherits the environment as it is")

	env, err = (&Bridge{Sudo: true}).childEnv()
	require.NoError(t, err)
	assert.Nil(t, env, "sudo alone is not an error")

	env, err = (&Bridge{Env: []string{entry}}).childEnv()
	require.NoError(t, err)
	require.Len(t, env, len(os.Environ())+1)
	assert.Equal(t, os.Environ(), env[:len(env)-1], "the environment of this process is kept")
	assert.Equal(t, entry, env[len(env)-1], "and the entry is added to it")

	env, err = (&Bridge{Env: []string{entry}, Sudo: true}).childEnv()
	require.ErrorIs(t, err, errEnvThroughSudo)
	assert.Nil(t, env)
}

// Env with Sudo fails before anything is started: a child that sudo started
// without its credential would go on without it.
func TestStartChildRefusesEnvThroughSudo(t *testing.T) {
	b := &Bridge{
		PPPDPath: filepath.Join(t.TempDir(), "no-such-pppd"),
		Sudo:     true,
		Env:      []string{"PPPBRIDGE_TEST_SECRET=" + redactionPassword},
		Logger:   zap.NewNop(),
	}
	_, _, _, _, err := b.startChild(context.Background())
	require.ErrorIs(t, err, errEnvThroughSudo)
}

// The entry reaches a real child through its environment, and is in no argument
// of that child and not in the environment of this process.
func TestStartChildGivesTheChildItsEnvironment(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh to stand in for the child")
	}
	const name = "PPPBRIDGE_TEST_SECRET"
	_, inherited := os.LookupEnv(name)
	require.False(t, inherited, "the test needs a variable that this process does not have")

	b := &Bridge{
		PPPDPath: "/bin/sh",
		PPPDArgs: []string{"-c", `printf 'got:%s:end' "$` + name + `"; sleep 5`},
		Env:      []string{name + "=" + redactionPassword},
		Logger:   zap.NewNop(),
	}
	for _, arg := range b.PPPDArgs {
		require.NotContains(t, arg, redactionPassword)
	}

	ctx, cancel := context.WithCancel(context.Background())
	reader, _, cleanup, waitFn, err := b.startChild(ctx)
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		cleanup()
		_ = waitFn()
	})

	want := []byte("got:" + redactionPassword + ":end")
	got := make(chan []byte, 1)
	go func() {
		var seen []byte
		buf := make([]byte, 256)
		for !bytes.Contains(seen, want) {
			n, err := reader.Read(buf)
			seen = append(seen, buf[:n]...)
			if err != nil {
				break
			}
		}
		got <- seen
	}()
	select {
	case seen := <-got:
		assert.Contains(t, string(seen), string(want))
	case <-time.After(testTimeout):
		t.Fatal("the child printed nothing")
	}
	_, inherited = os.LookupEnv(name)
	assert.False(t, inherited, "the entry is for the child only")
}
