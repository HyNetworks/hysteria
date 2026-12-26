package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/internal/tap"
	"github.com/apernet/hysteria/app/v2/internal/utils_test"
)

func validTapConfig() tapConfig {
	var c tapConfig
	c.Name = "hytap0"
	c.Gateway.IPv4 = "10.0.2.1"
	c.Gateway.PrefixLength = 24
	return c
}

func TestNewTAPServerDefaults(t *testing.T) {
	c := validTapConfig()
	server, err := newTAPServerForGOOS(c, &utils_test.MockEchoHyClient{}, "linux")
	require.NoError(t, err)
	assert.Equal(t, "hytap0", server.IfName)
	assert.Equal(t, uint32(tap.DefaultMTU), server.MTU)
	assert.Equal(t, tap.DefaultTimeout, server.Timeout)
	assert.Equal(t, tap.DefaultMaxUDPSessions, server.MaxUDPSessions)
	assert.Equal(t, "10.0.2.1", server.GatewayIPv4.String())
	assert.Equal(t, 24, server.PrefixLength)
	assert.Equal(t, tap.DefaultGatewayMAC, server.GatewayMAC)
}

func TestNewTAPServerPreservesExplicitValues(t *testing.T) {
	c := validTapConfig()
	c.MTU = 1400
	c.Timeout = 2 * time.Minute
	c.MaxUDPSessions = 2048
	c.Gateway.MAC = "02:aa:bb:cc:dd:ee"
	c.TCPForwarding = []tcpForwardingEntry{
		{Listen: "10.0.2.1:8080", Remote: "198.51.100.10:80"},
	}
	c.UDPForwarding = []udpForwardingEntry{
		{Listen: "10.0.2.1:5353", Remote: "1.1.1.1:53", Timeout: 30 * time.Second},
	}
	server, err := newTAPServerForGOOS(c, &utils_test.MockEchoHyClient{}, "linux")
	require.NoError(t, err)
	assert.Equal(t, uint32(1400), server.MTU)
	assert.Equal(t, 2*time.Minute, server.Timeout)
	assert.Equal(t, 2048, server.MaxUDPSessions)
	assert.Equal(t, [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}, server.GatewayMAC)
	require.Len(t, server.TCPForwarding, 1)
	assert.Equal(t, "10.0.2.1:8080", server.TCPForwarding[0].Listen.String())
	assert.Equal(t, "198.51.100.10:80", server.TCPForwarding[0].Remote)
	require.Len(t, server.UDPForwarding, 1)
	assert.Equal(t, "10.0.2.1:5353", server.UDPForwarding[0].Listen.String())
	assert.Equal(t, "1.1.1.1:53", server.UDPForwarding[0].Remote)
	assert.Equal(t, 30*time.Second, server.UDPForwarding[0].Timeout)
}

func TestNewTAPServerForwardingDefaults(t *testing.T) {
	c := validTapConfig()
	c.TCPForwarding = []tcpForwardingEntry{
		{Listen: "10.0.2.1:53", Remote: "1.1.1.1:53"},
	}
	c.UDPForwarding = []udpForwardingEntry{
		{Listen: "10.0.2.1:53", Remote: "1.1.1.1:53"},
	}
	server, err := newTAPServerForGOOS(c, &utils_test.MockEchoHyClient{}, "linux")
	require.NoError(t, err)
	require.Len(t, server.TCPForwarding, 1)
	require.Len(t, server.UDPForwarding, 1)
	assert.Equal(t, tap.DefaultUDPForwardTimeout, server.UDPForwarding[0].Timeout)
}

func TestNewTAPServerValidation(t *testing.T) {
	tests := []struct {
		name   string
		goos   string
		mutate func(*tapConfig)
		field  string
	}{
		{
			name:  "unsupported platform",
			goos:  "darwin",
			field: "tap",
		},
		{
			name:   "empty name",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Name = "" },
			field:  "tap.name",
		},
		{
			name:   "name too long",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Name = strings.Repeat("a", tap.MaxInterfaceNameLength+1) },
			field:  "tap.name",
		},
		{
			name:   "mtu too small",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.MTU = tap.MinMTU - 1 },
			field:  "tap.mtu",
		},
		{
			name:   "mtu too large",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.MTU = tap.MaxMTU + 1 },
			field:  "tap.mtu",
		},
		{
			name:   "negative timeout",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Timeout = -time.Second },
			field:  "tap.timeout",
		},
		{
			name:   "negative max udp sessions",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.MaxUDPSessions = -1 },
			field:  "tap.maxUDPSessions",
		},
		{
			name:   "empty gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "invalid gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "not-an-ip" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "ipv6 gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "2001:db8::1" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "unspecified gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "0.0.0.0" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "multicast gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "224.0.0.1" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "limited broadcast gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "255.255.255.255" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "subnet network gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "10.0.2.0" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "subnet broadcast gateway",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.IPv4 = "10.0.2.255" },
			field:  "tap.gateway.ipv4",
		},
		{
			name:   "prefix zero",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.PrefixLength = 0 },
			field:  "tap.gateway.prefixLength",
		},
		{
			name:   "prefix 31",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.PrefixLength = 31 },
			field:  "tap.gateway.prefixLength",
		},
		{
			name:   "prefix 32",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.PrefixLength = 32 },
			field:  "tap.gateway.prefixLength",
		},
		{
			name:   "invalid gateway mac",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.MAC = "not-a-mac" },
			field:  "tap.gateway.mac",
		},
		{
			name:   "eui64 gateway mac",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.MAC = "02:00:00:00:00:01:02:03" },
			field:  "tap.gateway.mac",
		},
		{
			name:   "zero gateway mac",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.MAC = "00:00:00:00:00:00" },
			field:  "tap.gateway.mac",
		},
		{
			name:   "multicast gateway mac",
			goos:   "linux",
			mutate: func(c *tapConfig) { c.Gateway.MAC = "03:00:00:00:00:01" },
			field:  "tap.gateway.mac",
		},
		{
			name: "tcp listen empty",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "", Remote: "1.1.1.1:53"}}
			},
			field: "tap.tcpForwarding[0].listen",
		},
		{
			name: "tcp listen malformed",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "not-an-address", Remote: "1.1.1.1:53"}}
			},
			field: "tap.tcpForwarding[0].listen",
		},
		{
			name: "tcp listen ipv6",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "[2001:db8::1]:53", Remote: "1.1.1.1:53"}}
			},
			field: "tap.tcpForwarding[0].listen",
		},
		{
			name: "tcp listen wrong host",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "10.0.2.2:53", Remote: "1.1.1.1:53"}}
			},
			field: "tap.tcpForwarding[0].listen",
		},
		{
			name: "tcp listen port zero",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "10.0.2.1:0", Remote: "1.1.1.1:53"}}
			},
			field: "tap.tcpForwarding[0].listen",
		},
		{
			name: "tcp remote empty",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "10.0.2.1:53", Remote: ""}}
			},
			field: "tap.tcpForwarding[0].remote",
		},
		{
			name: "tcp remote missing port",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "10.0.2.1:53", Remote: "1.1.1.1"}}
			},
			field: "tap.tcpForwarding[0].remote",
		},
		{
			name: "tcp remote invalid port",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{{Listen: "10.0.2.1:53", Remote: "1.1.1.1:70000"}}
			},
			field: "tap.tcpForwarding[0].remote",
		},
		{
			name: "tcp duplicate listener",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.TCPForwarding = []tcpForwardingEntry{
					{Listen: "10.0.2.1:53", Remote: "1.1.1.1:53"},
					{Listen: "10.0.2.1:53", Remote: "8.8.8.8:53"},
				}
			},
			field: "tap.tcpForwarding[1].listen",
		},
		{
			name: "udp listen wrong host",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.UDPForwarding = []udpForwardingEntry{{Listen: "10.0.2.2:53", Remote: "1.1.1.1:53"}}
			},
			field: "tap.udpForwarding[0].listen",
		},
		{
			name: "udp listen ipv6",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.UDPForwarding = []udpForwardingEntry{{Listen: "[2001:db8::1]:53", Remote: "1.1.1.1:53"}}
			},
			field: "tap.udpForwarding[0].listen",
		},
		{
			name: "udp listen port zero",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.UDPForwarding = []udpForwardingEntry{{Listen: "10.0.2.1:0", Remote: "1.1.1.1:53"}}
			},
			field: "tap.udpForwarding[0].listen",
		},
		{
			name: "udp remote empty",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.UDPForwarding = []udpForwardingEntry{{Listen: "10.0.2.1:53", Remote: ""}}
			},
			field: "tap.udpForwarding[0].remote",
		},
		{
			name: "udp remote invalid",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.UDPForwarding = []udpForwardingEntry{{Listen: "10.0.2.1:53", Remote: "bad"}}
			},
			field: "tap.udpForwarding[0].remote",
		},
		{
			name: "udp timeout negative",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.UDPForwarding = []udpForwardingEntry{{Listen: "10.0.2.1:53", Remote: "1.1.1.1:53", Timeout: -time.Second}}
			},
			field: "tap.udpForwarding[0].timeout",
		},
		{
			name: "udp duplicate listener",
			goos: "linux",
			mutate: func(c *tapConfig) {
				c.UDPForwarding = []udpForwardingEntry{
					{Listen: "10.0.2.1:53", Remote: "1.1.1.1:53"},
					{Listen: "10.0.2.1:53", Remote: "8.8.8.8:53"},
				}
			},
			field: "tap.udpForwarding[1].listen",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := validTapConfig()
			if test.mutate != nil {
				test.mutate(&c)
			}
			_, err := newTAPServerForGOOS(c, &utils_test.MockEchoHyClient{}, test.goos)
			require.Error(t, err)
			var ce configError
			require.ErrorAs(t, err, &ce)
			assert.Equal(t, test.field, ce.Field)
		})
	}
}

func TestNewTAPServerSlash30Gateway(t *testing.T) {
	c := validTapConfig()
	c.Gateway.IPv4 = "10.0.2.1"
	c.Gateway.PrefixLength = 30
	_, err := newTAPServerForGOOS(c, &utils_test.MockEchoHyClient{}, "linux")
	require.NoError(t, err)
}

func TestNewTAPServerForwardingRemoteFormats(t *testing.T) {
	c := validTapConfig()
	c.TCPForwarding = []tcpForwardingEntry{
		{Listen: "10.0.2.1:53", Remote: "1.1.1.1:53"},
		{Listen: "10.0.2.1:54", Remote: "[2001:db8::1]:53"},
		{Listen: "10.0.2.1:55", Remote: "example.com:53"},
	}
	_, err := newTAPServerForGOOS(c, &utils_test.MockEchoHyClient{}, "linux")
	require.NoError(t, err)
}
