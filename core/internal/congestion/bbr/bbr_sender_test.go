package bbr

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

func TestSetMaxDatagramSizeRescalesPacketSizedWindows(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)
	const initialCongestionWindowPackets = congestion.ByteCount(20)
	const maxCongestionWindowPackets = congestion.ByteCount(80)

	b := newBbrSender(
		DefaultClock{},
		oldMaxDatagramSize,
		initialCongestionWindowPackets*oldMaxDatagramSize,
		maxCongestionWindowPackets*oldMaxDatagramSize,
		ProfileStandard,
	)
	b.congestionWindow = b.initialCongestionWindow

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.initialCongestionWindow)
	require.Equal(t, maxCongestionWindowPackets*newMaxDatagramSize, b.maxCongestionWindow)
	require.Equal(t, minCongestionWindowPackets*newMaxDatagramSize, b.minCongestionWindow)
	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.congestionWindow)
}

func TestSetMaxDatagramSizeClampsCongestionWindow(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)

	b := NewBbrSender(DefaultClock{}, oldMaxDatagramSize, ProfileStandard)
	b.congestionWindow = b.minCongestionWindow + oldMaxDatagramSize
	b.recoveryWindow = b.minCongestionWindow + oldMaxDatagramSize

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, b.minCongestionWindow, b.congestionWindow)
	require.Equal(t, b.minCongestionWindow, b.recoveryWindow)
}

func TestNewBbrSenderAppliesProfiles(t *testing.T) {
	testCases := []struct {
		name                                string
		profile                             Profile
		highGain                            float64
		highCwndGain                        float64
		congestionWindowGainConstant        float64
		numStartupRtts                      int64
		drainToTarget                       bool
		detectOvershooting                  bool
		bytesLostMultiplier                 uint8
		enableAckAggregationDuringStartup   bool
		expireAckAggregationInStartup       bool
		enableOverestimateAvoidance         bool
		reduceExtraAckedOnBandwidthIncrease bool
		probeRttSkippedIfSimilarRtt         bool
	}{
		{
			name:                         "standard",
			profile:                      ProfileStandard,
			highGain:                     defaultHighGain,
			highCwndGain:                 derivedHighCWNDGain,
			congestionWindowGainConstant: 2.0,
			numStartupRtts:               roundTripsWithoutGrowthBeforeExitingStartup,
			bytesLostMultiplier:          2,
			probeRttSkippedIfSimilarRtt:  true,
		},
		{
			name:                                "conservative",
			profile:                             ProfileConservative,
			highGain:                            2.25,
			highCwndGain:                        1.75,
			congestionWindowGainConstant:        1.75,
			numStartupRtts:                      2,
			drainToTarget:                       true,
			detectOvershooting:                  true,
			bytesLostMultiplier:                 1,
			enableOverestimateAvoidance:         true,
			reduceExtraAckedOnBandwidthIncrease: true,
			probeRttSkippedIfSimilarRtt:         true,
		},
		{
			name:                              "aggressive",
			profile:                           ProfileAggressive,
			highGain:                          3.0,
			highCwndGain:                      2.25,
			congestionWindowGainConstant:      2.5,
			numStartupRtts:                    4,
			bytesLostMultiplier:               2,
			enableAckAggregationDuringStartup: true,
			expireAckAggregationInStartup:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBbrSender(DefaultClock{}, congestion.InitialPacketSize, tc.profile)
			require.Equal(t, tc.profile, b.profile)
			require.Equal(t, tc.highGain, b.highGain)
			require.Equal(t, tc.highCwndGain, b.highCwndGain)
			require.Equal(t, tc.congestionWindowGainConstant, b.congestionWindowGainConstant)
			require.Equal(t, tc.numStartupRtts, b.numStartupRtts)
			require.Equal(t, tc.drainToTarget, b.drainToTarget)
			require.Equal(t, tc.detectOvershooting, b.detectOvershooting)
			require.Equal(t, tc.bytesLostMultiplier, b.bytesLostMultiplierWhileDetectingOvershooting)
			require.Equal(t, tc.enableAckAggregationDuringStartup, b.enableAckAggregationDuringStartup)
			require.Equal(t, tc.expireAckAggregationInStartup, b.expireAckAggregationInStartup)
			require.Equal(t, tc.enableOverestimateAvoidance, b.sampler.IsOverestimateAvoidanceEnabled())
			require.Equal(t, tc.reduceExtraAckedOnBandwidthIncrease, b.sampler.maxAckHeightTracker.reduceExtraAckedOnBandwidthIncrease)
			require.Equal(t, tc.probeRttSkippedIfSimilarRtt, b.probeRttSkippedIfSimilarRtt)
			require.Equal(t, b.highGain, b.pacingGain)
			require.Equal(t, b.highCwndGain, b.congestionWindowGain)
		})
	}
}

func TestParseProfile(t *testing.T) {
	profile, err := ParseProfile("")
	require.NoError(t, err)
	require.Equal(t, ProfileStandard, profile)

	profile, err = ParseProfile("Aggressive")
	require.NoError(t, err)
	require.Equal(t, ProfileAggressive, profile)

	_, err = ParseProfile("turbo")
	require.EqualError(t, err, `unsupported BBR profile "turbo"`)
}

type manualClock struct{ now monotime.Time }

func (c *manualClock) Now() monotime.Time { return c.now }

type fixedRTTStats struct {
	congestion.RTTStatsProvider
	minRTT time.Duration
}

func (s fixedRTTStats) MinRTT() time.Duration { return s.minRTT }

// runSteadyFlow sends one packet every 20 ms for the given duration and acks
// each one rtt(sendTime) later. With a 50 ms RTT a few packets are always in
// flight, so the connection never goes quiescent, but it stays far below the
// congestion window, i.e. app-limited. It reports whether PROBE_RTT was
// entered.
func runSteadyFlow(b *bbrSender, clock *manualClock, duration time.Duration, rtt func(sinceStart time.Duration) time.Duration) bool {
	const (
		tick         = 10 * time.Millisecond
		sendInterval = 20 * time.Millisecond
		packetSize   = congestion.ByteCount(1200)
	)
	type inFlightPacket struct {
		pn    congestion.PacketNumber
		ackAt monotime.Time
	}
	start := clock.now
	var (
		inFlight      []inFlightPacket
		bytesInFlight congestion.ByteCount
		nextPN        congestion.PacketNumber
		probeRtt      bool
	)
	for elapsed := time.Duration(0); elapsed < duration; elapsed += tick {
		clock.now = start.Add(elapsed)
		var acked []congestion.AckedPacketInfo
		for len(inFlight) > 0 && !inFlight[0].ackAt.After(clock.now) {
			acked = append(acked, congestion.AckedPacketInfo{
				PacketNumber: inFlight[0].pn,
				BytesAcked:   packetSize,
				ReceivedTime: clock.now,
			})
			inFlight = inFlight[1:]
		}
		if len(acked) > 0 {
			priorInFlight := bytesInFlight
			bytesInFlight -= packetSize * congestion.ByteCount(len(acked))
			b.OnCongestionEventEx(priorInFlight, clock.now, acked, nil)
			probeRtt = probeRtt || b.mode == bbrModeProbeRtt
		}
		if elapsed%sendInterval == 0 {
			b.OnPacketSent(clock.now, bytesInFlight, nextPN, packetSize, true)
			inFlight = append(inFlight, inFlightPacket{pn: nextPN, ackAt: clock.now.Add(rtt(elapsed))})
			bytesInFlight += packetSize
			nextPN++
		}
	}
	return probeRtt
}

func newSteadyFlowSender(profile Profile) (*bbrSender, *manualClock) {
	clock := &manualClock{now: monotime.Now()}
	b := NewBbrSender(clock, congestion.InitialPacketSize, profile)
	b.SetRTTStatsProvider(fixedRTTStats{minRTT: 50 * time.Millisecond})
	return b, clock
}

func TestProbeRttSkippedForAppLimitedFlowWithSimilarRtt(t *testing.T) {
	constantRtt := func(time.Duration) time.Duration { return 50 * time.Millisecond }

	for _, profile := range []Profile{ProfileStandard, ProfileConservative} {
		t.Run(string(profile), func(t *testing.T) {
			b, clock := newSteadyFlowSender(profile)
			require.False(t, runSteadyFlow(b, clock, 3*minRttExpiry, constantRtt))
			require.Equal(t, 50*time.Millisecond, b.minRtt)
		})
	}

	t.Run("disabled", func(t *testing.T) {
		b, clock := newSteadyFlowSender(ProfileStandard)
		b.probeRttSkippedIfSimilarRtt = false
		require.True(t, runSteadyFlow(b, clock, 3*minRttExpiry, constantRtt))
	})
}

func TestProbeRttNotSkippedWhenRttIncreased(t *testing.T) {
	b, clock := newSteadyFlowSender(ProfileStandard)
	rtt := func(sinceStart time.Duration) time.Duration {
		if sinceStart < time.Second {
			return 50 * time.Millisecond
		}
		return 60 * time.Millisecond // more than similarMinRttThreshold above min_rtt
	}
	require.True(t, runSteadyFlow(b, clock, 3*minRttExpiry, rtt))
}
