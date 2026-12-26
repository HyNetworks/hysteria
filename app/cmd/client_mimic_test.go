package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// "hysteria client" sets up Mimic before Config() has expanded a share URI.
func TestClientMimicServerURI(t *testing.T) {
	c := &clientConfig{
		Server: "hysteria2://pw@127.0.0.1:8443/",
		Mimic:  mimicConfig{Enabled: true},
	}
	require.NoError(t, c.validateMimic())
	addrs, err := c.mimicServerAddrs()
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	assert.Equal(t, "127.0.0.1:8443", addrs[0].String())
}

func TestClientMimicServerURIPortHopping(t *testing.T) {
	c := &clientConfig{
		Server: "hy2://pw@127.0.0.1:8443,9000-9010/",
		Mimic:  mimicConfig{Enabled: true},
	}
	assert.ErrorContains(t, c.validateMimic(), "port hopping")
}
