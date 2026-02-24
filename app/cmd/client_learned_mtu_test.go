package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testMTUKey = "0123456789abcdef"

// The protocol handler reads this file at the next bring-up and starts pppd
// with the figure in it, so the exact content is a contract with the reader.
func TestWritePPPLearnedMTUContent(t *testing.T) {
	tests := []struct {
		name       string
		configured int
		linkMRU    int
		pathMRU    int
		want       string
	}{
		{
			name:       "a figure below the configured one",
			configured: 1390, linkMRU: 1300, pathMRU: 1300,
			want: "mtu=1300\nfor=1390\nkey=" + testMTUKey + "\n",
		},
		{
			name:       "an equal figure is written too",
			configured: 1390, linkMRU: 1390, pathMRU: 1390,
			want: "mtu=1390\nfor=1390\nkey=" + testMTUKey + "\n",
		},
		{
			name:       "a figure above the configured one is capped",
			configured: 1390, linkMRU: 1500, pathMRU: 1500,
			want: "mtu=1390\nfor=1390\nkey=" + testMTUKey + "\n",
		},
		{
			name:       "the path figure is added when frames above it are split",
			configured: 1390, linkMRU: 1286, pathMRU: 1239,
			want: "mtu=1286\nfor=1390\nkey=" + testMTUKey + "\npath=1239\n",
		},
		{
			name:       "an unknown path figure adds nothing",
			configured: 1390, linkMRU: 1286, pathMRU: 0,
			want: "mtu=1286\nfor=1390\nkey=" + testMTUKey + "\n",
		},
		{
			name:       "a path figure above the recorded one adds nothing",
			configured: 1200, linkMRU: 1200, pathMRU: 1239,
			want: "mtu=1200\nfor=1200\nkey=" + testMTUKey + "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "slot.mtu")
			t.Setenv(pppMTUEnv, path)
			t.Setenv(pppMTUKeyEnv, testMTUKey)

			writePPPLearnedMTU(tt.configured, tt.linkMRU, tt.pathMRU)

			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(data))

			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			_, err = os.Stat(path + ".tmp")
			assert.ErrorIs(t, err, os.ErrNotExist, "the temporary file must not stay behind")
		})
	}
}

// A low figure from an earlier session must not outlive a session that
// measured the full one. This is what lets a link recover.
func TestWritePPPLearnedMTUReplacesAnEarlierLowFigure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "slot.mtu")
	t.Setenv(pppMTUEnv, path)
	t.Setenv(pppMTUKeyEnv, testMTUKey)

	writePPPLearnedMTU(1390, 1239, 1239)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "mtu=1239\nfor=1390\nkey="+testMTUKey+"\n", string(data))

	writePPPLearnedMTU(1390, 1390, 1390)
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "mtu=1390\nfor=1390\nkey="+testMTUKey+"\n", string(data))
}

// A session whose figure is unknown records none, and does not leave the figure
// of an earlier session standing as if it were its own.
func TestWritePPPLearnedMTURemovesTheFileWhenTheFigureIsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "slot.mtu")
	t.Setenv(pppMTUEnv, path)
	t.Setenv(pppMTUKeyEnv, testMTUKey)

	writePPPLearnedMTU(1390, 1239, 1239)
	require.FileExists(t, path)

	writePPPLearnedMTU(1390, 0, 0)
	_, err := os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)

	writePPPLearnedMTU(1390, 0, 0)
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist, "removing a file that is not there is not an error")
}

func TestWritePPPLearnedMTUNeedsAValidKey(t *testing.T) {
	keys := map[string]string{
		"no key":          "",
		"too short":       "0123456789abcde",
		"too long":        "0123456789abcdef0",
		"upper case":      "0123456789ABCDEF",
		"not hexadecimal": "0123456789abcdeg",
		"with a space":    "0123456789abcde ",
		"with a newline":  "0123456789abcde\n",
		"with a path":     "../../etc/passwd",
	}
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "slot.mtu")
			const earlier = "mtu=1239\nfor=1390\nkey=" + testMTUKey + "\n"
			require.NoError(t, os.WriteFile(path, []byte(earlier), 0o600))
			t.Setenv(pppMTUEnv, path)
			t.Setenv(pppMTUKeyEnv, key)

			writePPPLearnedMTU(1390, 1300, 1300)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, earlier, string(data), "without a valid key nothing may be written")

			writePPPLearnedMTU(1390, 0, 0)
			_, err = os.Stat(path)
			assert.NoError(t, err, "without a valid key nothing may be removed")
		})
	}
}

func TestWritePPPLearnedMTUIsInertWithoutAFileOrAConfiguredMRU(t *testing.T) {
	t.Run("no file named", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		t.Setenv(pppMTUEnv, "")
		t.Setenv(pppMTUKeyEnv, testMTUKey)

		writePPPLearnedMTU(1390, 1300, 1300)

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, "no path may be invented")
	})
	for name, configured := range map[string]int{"zero": 0, "negative": -1} {
		t.Run("configured MRU "+name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "slot.mtu")
			t.Setenv(pppMTUEnv, path)
			t.Setenv(pppMTUKeyEnv, testMTUKey)

			writePPPLearnedMTU(configured, 1300, 1300)
			_, err := os.Stat(path)
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

// The callback gets two figures and has a third, the configured MRU. All three
// are integers, so only distinct values show that each one reaches its place:
// the state file gets the link figure, and the learned-MTU file gets the link
// figure as mtu, the configured one as for and the path figure as path.
func TestPPPSessionUpPublishesEachFigureInItsPlace(t *testing.T) {
	const (
		configuredMRU = 1390
		linkMRU       = 1286
		pathMRU       = 1239
	)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "slot.state")
	mtuPath := filepath.Join(dir, "slot.mtu")
	t.Setenv(pppStateEnv, statePath)
	t.Setenv(pppMTUEnv, mtuPath)
	t.Setenv(pppMTUKeyEnv, testMTUKey)
	publisher, bytesPath := newTestPublisher(t, new(pppbridge.Counters))
	t.Cleanup(publisher.stop)

	pppSessionUp(publisher, configuredMRU)(linkMRU, pathMRU)

	state, err := os.ReadFile(statePath)
	require.NoError(t, err)
	assert.Equal(t, "state=up\nmtu=1286\n", string(state),
		"the state file gets the link figure and not the path figure")

	learned, err := os.ReadFile(mtuPath)
	require.NoError(t, err)
	assert.Equal(t, "mtu=1286\nfor=1390\nkey="+testMTUKey+"\npath=1239\n", string(learned))

	assert.FileExists(t, bytesPath, "the counters of the session are published with it")
}

// A session whose server reported no figure is still a session that is up. It
// publishes no figure, and it does not leave the figure of an earlier session
// in the learned-MTU file.
func TestPPPSessionUpWithoutAFigureFromTheServer(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "slot.state")
	mtuPath := filepath.Join(dir, "slot.mtu")
	t.Setenv(pppStateEnv, statePath)
	t.Setenv(pppMTUEnv, mtuPath)
	t.Setenv(pppMTUKeyEnv, testMTUKey)
	publisher, _ := newTestPublisher(t, new(pppbridge.Counters))
	t.Cleanup(publisher.stop)
	sessionUp := pppSessionUp(publisher, 1390)

	sessionUp(1286, 1239)
	require.FileExists(t, mtuPath)

	sessionUp(0, 0)

	state, err := os.ReadFile(statePath)
	require.NoError(t, err)
	assert.Equal(t, "state=up\n", string(state))
	_, err = os.Stat(mtuPath)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// The callback of a link that publishes no counters still writes both files.
func TestPPPSessionUpWithoutACounterPublisher(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "slot.state")
	mtuPath := filepath.Join(dir, "slot.mtu")
	t.Setenv(pppStateEnv, statePath)
	t.Setenv(pppMTUEnv, mtuPath)
	t.Setenv(pppMTUKeyEnv, testMTUKey)
	t.Setenv(pppBytesEnv, "")

	pppSessionUp(newPPPCounterPublisher(new(pppbridge.Counters)), 1390)(1390, 1390)

	state, err := os.ReadFile(statePath)
	require.NoError(t, err)
	assert.Equal(t, "state=up\nmtu=1390\n", string(state))
	learned, err := os.ReadFile(mtuPath)
	require.NoError(t, err)
	assert.Equal(t, "mtu=1390\nfor=1390\nkey="+testMTUKey+"\n", string(learned))
}

func TestValidPPPMTUKey(t *testing.T) {
	assert.True(t, validPPPMTUKey("0123456789abcdef"))
	assert.True(t, validPPPMTUKey("ffffffffffffffff"))
	assert.True(t, validPPPMTUKey("0000000000000000"))
	assert.False(t, validPPPMTUKey(""))
	assert.False(t, validPPPMTUKey("0123456789abcde"))
	assert.False(t, validPPPMTUKey("0123456789abcdef0"))
	assert.False(t, validPPPMTUKey("0123456789abcdeF"))
	assert.False(t, validPPPMTUKey("0123456789abcde-"))
}
