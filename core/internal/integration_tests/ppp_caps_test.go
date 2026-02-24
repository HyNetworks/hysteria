package integration_tests

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/ppp"
)

// The reassembly capability, end to end over a real QUIC connection.
//
// Each end declares in the PPP handshake that it reassembles fragment frames,
// and a fragment is sent only when both did. The client offers the capability
// for a datagram session and never for a session over reliable streams, and the
// server passes the offer to its handler in SessionParams.Fragment. These tests
// pin what each end concludes for every combination, because a wrong conclusion
// is silent: one end sends fragments that the other drops.

// capsPPPHandler records the SessionParams of each session and answers with a
// fixed capability mask, whatever the client offered.
type capsPPPHandler struct {
	answer   uint8
	sessions chan ppp.SessionParams
}

func newCapsPPPHandler(answer uint8) *capsPPPHandler {
	return &capsPPPHandler{answer: answer, sessions: make(chan ppp.SessionParams, 8)}
}

func (h *capsPPPHandler) HandlePPP(control io.ReadWriteCloser, params ppp.SessionParams, createDataIO func() (ppp.PPPDataIO, error), addr net.Addr, id string) {
	defer control.Close()

	select {
	case h.sessions <- params:
	default:
	}

	mtu := params.EffectiveMTU(pppHeaderLen)
	if err := protocol.WritePPPResponse(control, true, "OK", params.DataStreams, mtu, h.answer); err != nil {
		return
	}
	dataIO, err := createDataIO()
	if err != nil {
		return
	}
	defer dataIO.Close()

	_, _ = io.Copy(io.Discard, control)
}

// awaitParams returns the SessionParams of the next session the handler saw.
func (h *capsPPPHandler) awaitParams(t *testing.T) ppp.SessionParams {
	t.Helper()
	select {
	case params := <-h.sessions:
		return params
	case <-time.After(15 * time.Second):
		t.Fatal("the server handler did not see a PPP session")
		return ppp.SessionParams{}
	}
}

// Both ends declare the capability in a datagram session: the handler is told
// that the client reassembles, and the client learns that the server does.
func TestPPPReassemblyIsAgreedInDatagramMode(t *testing.T) {
	h := newCapsPPPHandler(ppp.CapReassembly)
	addr := startPPPServer(t, h, fixedPacketSize)
	c := startPPPClient(t, addr, true, fixedPacketSize)

	pppConn, err := c.PPP(0, 0)
	require.NoError(t, err)
	defer pppConn.Close()

	params := h.awaitParams(t)
	assert.Equal(t, 0, params.DataStreams)
	assert.True(t, params.Fragment, "the client declares that it reassembles in a datagram session")
	assert.True(t, pppConn.Fragment, "both ends declared the capability")
	assert.Positive(t, pppConn.MTU, "the capability does not replace the measured MTU")
	assert.Equal(t, params.EffectiveMTU(pppHeaderLen), pppConn.MTU)
}

// A handler that answers with plain padding is what a server without the
// capability looks like to the client. The client offered, the server did not
// answer, and so neither end may send a fragment.
func TestPPPReassemblyIsNotAgreedWithAPeerThatAnswersWithPlainPadding(t *testing.T) {
	h := newCapsPPPHandler(0)
	addr := startPPPServer(t, h, fixedPacketSize)
	c := startPPPClient(t, addr, true, fixedPacketSize)

	pppConn, err := c.PPP(0, 0)
	require.NoError(t, err)
	defer pppConn.Close()

	params := h.awaitParams(t)
	assert.True(t, params.Fragment, "the client still offers: it cannot know the answer in advance")
	assert.False(t, pppConn.Fragment, "a server that did not declare the capability gets no fragments")
	assert.Positive(t, pppConn.MTU, "the session itself is established as before")
}

// A session over reliable streams has no per-frame budget to exceed, so the
// client does not offer the capability and the handler is not told to use it.
// A handler that declares it all the same changes nothing at the client.
func TestPPPReassemblyIsNotOfferedWithDataStreams(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer uint8
	}{
		{"the handler answers with plain padding", 0},
		{"the handler declares the capability unasked", ppp.CapReassembly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCapsPPPHandler(tc.answer)
			addr := startPPPServer(t, h, fixedPacketSize)
			c := startPPPClient(t, addr, false, fixedPacketSize)

			pppConn, err := c.PPP(2, 0)
			require.NoError(t, err)
			defer pppConn.Close()

			params := h.awaitParams(t)
			assert.Equal(t, 2, params.DataStreams)
			assert.False(t, params.Fragment, "nothing was offered for a session over streams")
			assert.False(t, pppConn.Fragment, "and the client concludes nothing from an answer to no offer")
		})
	}
}
