package bbr

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

const testPacketSize = congestion.ByteCount(1200)

type constantRTT struct {
	congestion.RTTStatsProvider
	rtt time.Duration
}

func (c constantRTT) MinRTT() time.Duration { return c.rtt }

type packetInFlight struct {
	number congestion.PacketNumber
	size   congestion.ByteCount
	due    monotime.Time // when the sender learns what became of it
	lost   bool
}

// testPath feeds a sender the way quic-go does, one ACK at a time.
type testPath struct {
	b             *bbrSender
	now           monotime.Time
	nextNumber    congestion.PacketNumber
	bytesInFlight congestion.ByteCount
	inFlight      []packetInFlight
}

func newTestPath(profile Profile, minRTT time.Duration) *testPath {
	b := NewBbrSender(DefaultClock{}, testPacketSize, profile)
	b.SetRTTStatsProvider(constantRTT{rtt: minRTT})
	return &testPath{b: b, now: monotime.Now()}
}

func (p *testPath) sendACK() {
	p.b.OnPacketSent(p.now, p.bytesInFlight, p.nextNumber, 40, false)
	p.nextNumber++
}

func (p *testPath) send(size congestion.ByteCount, rtt time.Duration, lost bool) {
	p.bytesInFlight += size
	p.b.OnPacketSent(p.now, p.bytesInFlight, p.nextNumber, size, true)
	p.inFlight = append(p.inFlight, packetInFlight{p.nextNumber, size, p.now.Add(rtt), lost})
	p.nextNumber++
}

func (p *testPath) wait(d time.Duration) {
	end := p.now.Add(d)
	for len(p.inFlight) > 0 && !p.inFlight[0].due.After(end) {
		pkt := p.inFlight[0]
		p.inFlight = p.inFlight[1:]
		p.now = pkt.due
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		if pkt.lost {
			lost = append(lost, congestion.LostPacketInfo{PacketNumber: pkt.number, BytesLost: pkt.size})
		} else {
			acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pkt.number, BytesAcked: pkt.size, ReceivedTime: p.now})
		}
		p.b.OnCongestionEventEx(p.bytesInFlight, p.now, acked, lost)
		p.bytesInFlight -= pkt.size
	}
	p.now = end
}

func forEachProfile(t *testing.T, test func(t *testing.T, profile Profile)) {
	for _, profile := range []Profile{ProfileConservative, ProfileStandard, ProfileAggressive} {
		t.Run(string(profile), func(t *testing.T) { test(t, profile) })
	}
}

// The receiving side of a transfer sends ACKs, a PING with every 20th of them,
// and window updates. If that trickle ended STARTUP, a later transfer in this
// direction would have to start from its rate.
func TestStartupSurvivesACKStream(t *testing.T) {
	testCases := []struct {
		name  string
		every time.Duration
		size  congestion.ByteCount
	}{
		{name: "0.5 Mbps", every: time.Millisecond, size: 60},
		{name: "5 Mbps", every: 250 * time.Microsecond, size: 150},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			forEachProfile(t, func(t *testing.T, profile Profile) {
				p := newTestPath(profile, 100*time.Millisecond)
				start := p.now
				for p.now.Sub(start) < 4*time.Second {
					for range 19 {
						p.sendACK()
					}
					rtt := 100 * time.Millisecond
					if p.now.Sub(start) > 300*time.Millisecond {
						rtt = 120 * time.Millisecond // the transfer has filled a queue
					}
					p.send(tc.size, rtt, false)
					p.wait(tc.every)
				}
				require.Equal(t, bbrMode(bbrModeStartup), p.b.mode)
				require.False(t, p.b.isAtFullBandwidth)
			})
		})
	}
}

// A sender with unlimited data must leave STARTUP once the path is full.
func TestStartupEndsWhenPathIsFull(t *testing.T) {
	forEachProfile(t, func(t *testing.T, profile Profile) {
		p := newTestPath(profile, 50*time.Millisecond)
		pathFree := p.now
		for range 2000 {
			for p.b.CanSend(p.bytesInFlight) {
				if pathFree.Before(p.now) {
					pathFree = p.now
				}
				pathFree = pathFree.Add(time.Millisecond) // 9.6 Mbps
				p.send(testPacketSize, pathFree.Sub(p.now)+50*time.Millisecond, false)
			}
			p.wait(time.Millisecond)
		}
		require.True(t, p.b.isAtFullBandwidth)
	})
}

// So must one that sends more than the path can carry, even if it never fills
// its congestion window: nothing else reacts to loss in STARTUP.
func TestStartupEndsWhenPathDropsPackets(t *testing.T) {
	testCases := []struct {
		name string
		size congestion.ByteCount
		acks int // ACK-only packets sent along with each packet
	}{
		{name: "messages", size: testPacketSize},
		{name: "small datagrams", size: testPacketSize / 4},
		{name: "upload during a download", size: testPacketSize, acks: 19},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			forEachProfile(t, func(t *testing.T, profile Profile) {
				p := newTestPath(profile, 100*time.Millisecond)
				every := 4 * time.Millisecond * time.Duration(tc.size) / time.Duration(testPacketSize) // 2.4 Mbps
				for i := range 1000 {
					for range tc.acks {
						p.sendACK()
					}
					p.send(tc.size, 100*time.Millisecond, i%3 == 2)
					p.wait(every)
				}
				require.True(t, p.b.isAtFullBandwidth)
			})
		})
	}
}
