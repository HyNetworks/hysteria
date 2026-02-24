package ppplog

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const (
	testUser     = "alice"
	testPassword = "hunter2"
)

// frame builds a PPP frame with the address and control octets and a two-octet
// protocol field.
func frame(proto uint16, body []byte) []byte {
	return append([]byte{0xFF, 0x03, byte(proto >> 8), byte(proto)}, body...)
}

// packet builds a Code, Identifier, Length, Data packet, the form that LCP, the
// network control protocols, PAP and CHAP share.
func packet(code, id byte, data []byte) []byte {
	length := 4 + len(data)
	return append([]byte{code, id, byte(length >> 8), byte(length)}, data...)
}

// papRequest is a PAP Authenticate-Request for the test user and password.
func papRequest() []byte {
	data := []byte{byte(len(testUser))}
	data = append(data, testUser...)
	data = append(data, byte(len(testPassword)))
	data = append(data, testPassword...)
	return packet(1, 1, data)
}

// logged writes the fields of one frame through a logger and returns the entry
// as a reader of the log has it.
func logged(t *testing.T, f []byte) map[string]interface{} {
	t.Helper()
	core, logs := observer.New(zap.DebugLevel)
	zap.New(core).Debug("frame", FrameFields(f)...)
	require.Equal(t, 1, logs.Len())
	return logs.All()[0].ContextMap()
}

// assertNoCredential fails when a field holds the user name or the password, as
// text or as hexadecimal.
func assertNoCredential(t *testing.T, fields map[string]interface{}) {
	t.Helper()
	for key, value := range fields {
		text := strings.ToLower(fmt.Sprint(value))
		for _, secret := range []string{testUser, testPassword} {
			assert.NotContains(t, text, secret, "field %s holds a credential", key)
			assert.NotContains(t, text, hex.EncodeToString([]byte(secret)), "field %s holds a credential in hex", key)
		}
	}
}

func TestRedactArgs(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"value in the next word", []string{"pass", "hunter2", "mtu", "1400"}, []string{"pass", Redacted, "mtu", "1400"}},
		{"value after an equals sign", []string{"--api-key=hunter2"}, []string{"--api-key=" + Redacted}},
		{"compound name", []string{"lac-password", "hunter2"}, []string{"lac-password", Redacted}},
		{"a value that is also a name", []string{"user", "password", "password", "hunter2"}, []string{"user", "password", Redacted, Redacted}},
		{"a hidden value that looks like an assignment", []string{"password", "key=hunter2"}, []string{"password", Redacted}},
		{"a name that only contains a secret word", []string{"passive", "noauth"}, []string{"passive", "noauth"}},
		{"a secret name as the last word", []string{"mtu", "1400", "password"}, []string{"mtu", "1400", "password"}},
		{"nothing to hide", []string{"listen", "127.0.0.1:8443"}, []string{"listen", "127.0.0.1:8443"}},
		{"pppd password", []string{"user", "alice", "password", "hunter2"}, []string{"user", "alice", "password", Redacted}},
		{"the word after a password is kept", []string{"password", "MyPassword1", "mtu", "1400"}, []string{"password", Redacted, "mtu", "1400"}},
		{"an assignment as its own word", []string{"set", "PPP_PASSWORD=hunter2"}, []string{"set", "PPP_PASSWORD=" + Redacted}},
		{"the name of an environment variable", []string{"password-env", "PPP_SSTP_PASSWORD"}, []string{"password-env", Redacted}},
		{"upper case and underscores", []string{"LAC_PASSWORD", "hunter2"}, []string{"LAC_PASSWORD", Redacted}},
		{"leading plus", []string{"+secret", "hunter2"}, []string{"+secret", Redacted}},
		{"an equals sign with no name", []string{"=hunter2"}, []string{"=hunter2"}},
		{"a variable name with no secret word", []string{"password-env", "PPP_SSTP_AUTH", "mss-clamp", "1360"}, []string{"password-env", Redacted, "mss-clamp", "1360"}},
		{"a word that is a command line with a password", []string{"pty", "sstpc --user alice --password hunter2 gw.example.net", "noauth"}, []string{"pty", Redacted, "noauth"}},
		{"a word that is a command line with an assignment", []string{"pty", "sstpc --password=hunter2 gw.example.net"}, []string{"pty", Redacted}},
		{"a word that is a command line with no secret", []string{"pty", "sstpc --user alice gw.example.net"}, []string{"pty", "sstpc --user alice gw.example.net"}},
		{"a command line that ends in a secret name", []string{"pty", "sstpc --password", "hunter2", "noauth"}, []string{"pty", Redacted, Redacted, "noauth"}},
		{"a command line with an assignment first", []string{"pty", "sstpc --key=hunter2 --user alice", "noauth"}, []string{"pty", Redacted, "noauth"}},
		{"a value with white space", []string{"password", "hunter2 and more", "mtu", "1400"}, []string{"password", Redacted, "mtu", "1400"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := append([]string(nil), c.in...)
			got := RedactArgs(c.in)
			assert.Equal(t, c.want, got)
			assert.Equal(t, in, c.in, "the input must not change")
		})
	}
}

func TestRedactArgsReturnsItsOwnSlice(t *testing.T) {
	in := []string{"user", "alice", "password", "hunter2"}
	got := RedactArgs(in)
	require.Len(t, got, len(in))
	got[0] = "changed"
	assert.Equal(t, "user", in[0], "the result must not share the array of the input")
	assert.Equal(t, "hunter2", in[3], "the child still gets the password")

	assert.Empty(t, RedactArgs(nil))
	assert.NotNil(t, RedactArgs(nil))
	assert.Empty(t, RedactArgs([]string{}))
}

func TestSplitFrameReadsBothFormsAndNeverPanics(t *testing.T) {
	for _, tc := range []struct {
		name      string
		frame     []byte
		wantOK    bool
		wantProto uint16
		wantBody  []byte
	}{
		{"uncompressed LCP", []byte{0xC0, 0x21, 0x01}, true, 0xC021, []byte{0x01}},
		{"uncompressed IPv4", []byte{0x00, 0x21, 0x45}, true, 0x0021, []byte{0x45}},
		{"with address and control", []byte{0xFF, 0x03, 0x80, 0x21, 0xAA}, true, 0x8021, []byte{0xAA}},
		{"compressed IPv4", []byte{0x21, 0x45}, true, 0x0021, []byte{0x45}},
		{"compressed after address and control", []byte{0xFF, 0x03, 0x21, 0x45}, true, 0x0021, []byte{0x45}},
		{"compressed multilink", []byte{0x3D, 0xC0}, true, 0x003D, []byte{0xC0}},
		{"a protocol field and nothing after it", []byte{0xC0, 0x21}, true, 0xC021, []byte{}},
		{"bare address and control", []byte{0xFF, 0x03}, true, 0x00FF, []byte{0x03}},
		{"nothing at all", nil, false, 0, nil},
		{"empty", []byte{}, false, 0, nil},
		{"half an uncompressed field", []byte{0xC0}, false, 0, nil},
		{"half an uncompressed field after address and control", []byte{0xFF, 0x03, 0xC0}, false, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				proto, body, ok := splitFrame(tc.frame)
				assert.Equal(t, tc.wantOK, ok)
				assert.Equal(t, tc.wantProto, proto)
				assert.Equal(t, tc.wantBody, body)
			})
		})
	}
}

// A frame that is too short to hold a protocol field has no protocol that can
// be named, so its log line has the size and no "proto" field. A field with the
// value 0 would read as a protocol number that the frame does not have.
func TestFrameFieldsLeaveOutAProtocolThatIsNotKnown(t *testing.T) {
	for _, f := range [][]byte{
		nil,
		{},
		{0xC0},
		{0x00},
		{0xFF, 0x03, 0xC0},
	} {
		fields := logged(t, f)
		assert.Len(t, fields, 1, "frame %x: only the size is logged", f)
		assert.EqualValues(t, len(f), fields["bytes"])
		assert.NotContains(t, fields, "proto", "frame %x", f)
	}

	fields := logged(t, []byte{0x00, 0x21})
	assert.EqualValues(t, 0x0021, fields["proto"], "a frame that is only a protocol field has that protocol")
	assert.NotContains(t, fields, "code")
}

func TestFrameFieldsWithholdTheContentOfCredentialFrames(t *testing.T) {
	pap := papRequest()
	chapResponse := packet(2, 1, append(append([]byte{16}, bytes.Repeat([]byte{0xAB}, 16)...), testUser...))
	eapIdentity := packet(2, 1, append([]byte{1}, testUser...))
	protocolReject := packet(8, 3, append([]byte{0xC0, 0x23}, pap...))
	echo := packet(9, 4, append([]byte{0, 0, 0, 0}, testPassword...))
	identification := packet(12, 5, append([]byte{0, 0, 0, 0}, testUser...))

	for _, tc := range []struct {
		name      string
		frame     []byte
		wantProto uint16
		hasCode   bool
		wantCode  uint8
	}{
		{"PAP request", frame(0xC023, pap), 0xC023, false, 0},
		{"PAP request without address and control", append([]byte{0xC0, 0x23}, pap...), 0xC023, false, 0},
		{"CHAP response", frame(0xC223, chapResponse), 0xC223, false, 0},
		{"EAP identity", frame(0xC227, eapIdentity), 0xC227, false, 0},
		{"LCP Protocol-Reject that holds a PAP request", frame(0xC021, protocolReject), 0xC021, true, 8},
		{"LCP Echo-Request", frame(0xC021, echo), 0xC021, true, 9},
		{"LCP Identification", frame(0xC021, identification), 0xC021, true, 12},
		{"LCP Terminate-Request", frame(0xC021, packet(5, 6, []byte(testPassword))), 0xC021, true, 5},
		{"IPCP Code-Reject", frame(0x8021, packet(7, 7, pap)), 0x8021, true, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := logged(t, tc.frame)
			assert.EqualValues(t, len(tc.frame), fields["bytes"])
			assert.EqualValues(t, tc.wantProto, fields["proto"])
			assert.NotContains(t, fields, "hex")
			if tc.hasCode {
				assert.EqualValues(t, tc.wantCode, fields["code"])
			} else {
				assert.NotContains(t, fields, "code")
			}
			assertNoCredential(t, fields)
		})
	}
}

// The head that is printed is bounded, and a frame that is cut says how long it
// was.
func TestHexHeadIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
		want string
	}{
		{"empty", 0, ""},
		{"one octet", 1, "aa"},
		{"exactly the limit", hexHeadMax, strings.Repeat("aa", hexHeadMax)},
		{"one over the limit", hexHeadMax + 1, strings.Repeat("aa", hexHeadMax) + "...(65 total)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hexHead(bytes.Repeat([]byte{0xAA}, tc.n)))
		})
	}
	assert.Equal(t, "", hexHead(nil))
}

func TestFrameFieldsPrintConfigurePackets(t *testing.T) {
	long := frame(0xC021, packet(1, 1, bytes.Repeat([]byte{0x05}, 92)))
	require.Len(t, long, 100)
	fields := logged(t, long)
	assert.EqualValues(t, 100, fields["bytes"])
	assert.EqualValues(t, 0xC021, fields["proto"])
	assert.EqualValues(t, 1, fields["code"])
	assert.Equal(t, hex.EncodeToString(long[:64])+"...(100 total)", fields["hex"])

	for _, tc := range []struct {
		name  string
		proto uint16
		code  byte
	}{
		{"LCP Configure-Request", 0xC021, 1},
		{"LCP Configure-Ack", 0xC021, 2},
		{"LCP Configure-Nak", 0xC021, 3},
		{"LCP Configure-Reject", 0xC021, 4},
		{"IPCP Configure-Nak", 0x8021, 3},
		{"IPV6CP Configure-Request", 0x8057, 1},
		{"first network control protocol", 0x8001, 2},
		{"last network control protocol", 0xBEFF, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := frame(tc.proto, packet(tc.code, 9, []byte{0x03, 0x06, 192, 0, 2, 1}))
			fields := logged(t, f)
			assert.EqualValues(t, tc.proto, fields["proto"])
			assert.EqualValues(t, tc.code, fields["code"])
			assert.Equal(t, hex.EncodeToString(f), fields["hex"])
		})
	}

	compressed := append([]byte{0xC0, 0x21}, packet(1, 1, []byte{0x01, 0x04, 0x05, 0xDC})...)
	fields = logged(t, compressed)
	assert.Equal(t, hex.EncodeToString(compressed), fields["hex"],
		"a frame without address and control is classified the same way")
}

func TestFrameFieldsPrintNoUserData(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, 40)
	for _, tc := range []struct {
		name      string
		frame     []byte
		wantProto uint16
	}{
		{"IPv4", frame(0x0021, payload), 0x0021},
		{"IPv6", frame(0x0057, payload), 0x0057},
		{"Multilink first fragment", frame(0x003D, append([]byte{0x80, 0x00, 0x00, 0x01}, payload...)), 0x003D},
		{"Multilink continuation with short sequence numbers and compressed headers", append([]byte{0x3D, 0x00, 0x02}, payload...), 0x003D},
		{"compressed IPv4", append([]byte{0x21}, payload...), 0x0021},
		{"a protocol just under the network control range", frame(0x7EFF, packet(1, 1, payload)), 0x7EFF},
		{"a protocol just over the network control range", frame(0xC001, packet(1, 1, payload)), 0xC001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := logged(t, tc.frame)
			assert.Len(t, fields, 2, "only the size and the protocol are logged")
			assert.EqualValues(t, len(tc.frame), fields["bytes"])
			assert.EqualValues(t, tc.wantProto, fields["proto"])
		})
	}
}

func TestFrameFieldsNeverPanicOnShortFrames(t *testing.T) {
	for _, f := range [][]byte{
		nil,
		{},
		{0xC0},
		{0xFF},
		{0xFF, 0x03},
		{0xFF, 0x03, 0xC0},
		{0xC0, 0x21},
		{0xFF, 0x03, 0xC0, 0x21},
		{0xFF, 0x03, 0x80, 0x21},
	} {
		assert.NotPanics(t, func() {
			fields := logged(t, f)
			assert.EqualValues(t, len(f), fields["bytes"])
			assert.NotContains(t, fields, "hex")
			assert.NotContains(t, fields, "code", "a frame with no octet after the protocol has no code")
		}, "frame %x", f)
	}
}

func TestFrameFieldsLeaveTheFrameAsItWas(t *testing.T) {
	for _, f := range [][]byte{
		frame(0xC023, papRequest()),
		frame(0xC021, packet(1, 1, bytes.Repeat([]byte{0x05}, 92))),
		frame(0x0021, bytes.Repeat([]byte{0x5A}, 40)),
	} {
		before := append([]byte(nil), f...)
		_ = FrameFields(f)
		assert.Equal(t, before, f)
	}
}
