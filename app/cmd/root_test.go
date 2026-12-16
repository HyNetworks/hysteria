package cmd

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

func TestBuildLoggerConfigColor(t *testing.T) {
	entry := zapcore.Entry{
		Level:   zapcore.InfoLevel,
		Time:    time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		Message: "server mode",
	}

	tests := []struct {
		name      string
		format    string
		color     string
		isTTY     bool
		noColor   string
		termEnv   string
		wantANSI  bool
		wantLevel string
		wantErr   string
	}{
		{
			name:      "auto on tty enables color",
			format:    "console",
			color:     "auto",
			isTTY:     true,
			termEnv:   "xterm-256color",
			wantANSI:  true,
			wantLevel: "\x1b[34mINFO\x1b[0m",
		},
		{
			name:      "auto on non-tty disables color",
			format:    "console",
			color:     "auto",
			isTTY:     false,
			termEnv:   "xterm-256color",
			wantANSI:  false,
			wantLevel: "\tINFO\t",
		},
		{
			name:      "auto respects NO_COLOR on tty",
			format:    "console",
			color:     "auto",
			isTTY:     true,
			noColor:   "1",
			termEnv:   "xterm-256color",
			wantANSI:  false,
			wantLevel: "\tINFO\t",
		},
		{
			name:      "auto respects TERM=dumb on tty",
			format:    "console",
			color:     "auto",
			isTTY:     true,
			termEnv:   "dumb",
			wantANSI:  false,
			wantLevel: "\tINFO\t",
		},
		{
			name:      "always forces color even on non-tty and with NO_COLOR",
			format:    "console",
			color:     "ALWAYS",
			isTTY:     false,
			noColor:   "1",
			termEnv:   "dumb",
			wantANSI:  true,
			wantLevel: "\x1b[34mINFO\x1b[0m",
		},
		{
			name:      "never disables color even on tty",
			format:    "console",
			color:     "Never",
			isTTY:     true,
			termEnv:   "xterm-256color",
			wantANSI:  false,
			wantLevel: "\tINFO\t",
		},
		{
			name:      "json ignores color mode and stays lowercase",
			format:    "json",
			color:     "always",
			isTTY:     true,
			termEnv:   "xterm-256color",
			wantANSI:  false,
			wantLevel: `"level":"info"`,
		},
		{
			name:    "invalid log color returns error",
			format:  "console",
			color:   "invalid",
			isTTY:   true,
			wantErr: "unsupported log color: invalid",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := buildLoggerConfig("info", tc.format, tc.color, tc.isTTY, tc.noColor, tc.termEnv)
			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)

			var enc zapcore.Encoder
			if tc.format == "json" {
				enc = zapcore.NewJSONEncoder(cfg.EncoderConfig)
			} else {
				enc = zapcore.NewConsoleEncoder(cfg.EncoderConfig)
			}
			buf, err := enc.EncodeEntry(entry, nil)
			require.NoError(t, err)
			defer buf.Free()

			out := buf.String()
			assert.Equal(t, tc.wantANSI, containsANSI(out), "output: %q", out)
			assert.Contains(t, out, tc.wantLevel)
		})
	}
}

func TestLogColorFlagRegistered(t *testing.T) {
	flag := rootCmd.PersistentFlags().Lookup("log-color")
	require.NotNil(t, flag)
	assert.Equal(t, "auto", flag.DefValue)
}

func containsANSI(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' {
			return true
		}
	}
	return false
}
