package client

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

func TestConfigInitialPacketSizeValidation(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}

	valid := []QUICConfig{
		{},
		{DisableChromeParrot: true},
		{InitialPacketSize: 1200, DisableChromeParrot: true},
		{InitialPacketSize: 1350, DisableChromeParrot: true},
		{InitialPacketSize: 1452, DisableChromeParrot: true},
	}
	for _, qc := range valid {
		cfg := &Config{ServerAddr: addr, QUICConfig: qc}
		require.NoError(t, cfg.verifyAndFill(), "qc=%+v", qc)
	}

	invalid := []struct {
		name string
		qc   QUICConfig
	}{
		{
			name: "below minimum",
			qc:   QUICConfig{InitialPacketSize: 1199, DisableChromeParrot: true},
		},
		{
			name: "above maximum",
			qc:   QUICConfig{InitialPacketSize: 1453, DisableChromeParrot: true},
		},
		{
			name: "set with ChromeParrot enabled",
			qc:   QUICConfig{InitialPacketSize: 1200, DisableChromeParrot: false},
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{ServerAddr: addr, QUICConfig: tc.qc}
			err := cfg.verifyAndFill()
			var cfgErr coreErrs.ConfigError
			require.ErrorAs(t, err, &cfgErr)
			assert.Equal(t, "QUICConfig.InitialPacketSize", cfgErr.Field)
		})
	}
}
