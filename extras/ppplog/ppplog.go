// Package ppplog builds log fields for PPP frames and for the argument lists of
// PPP child processes without putting a credential in the log.
//
// It is for log lines only. Every function returns new values built from its
// input and keeps no reference to it, so nothing here has a path back to the
// frame that is forwarded or to the arguments that a child is started with.
package ppplog

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"go.uber.org/zap"
)

const (
	// Redacted replaces a secret value in a logged argument list.
	Redacted = "<redacted>"

	// hexHeadMax is the number of leading octets of a frame that FrameFields
	// prints.
	hexHeadMax = 64

	protocolLCP = 0xC021
	// Network control protocols have the numbers 0x8000 to 0xBFFF (RFC 1661 s2).
	protocolNCPFirst = 0x8000
	protocolNCPLast  = 0xBFFF

	// Codes 1 to 4 are Configure-Request, Configure-Ack, Configure-Nak and
	// Configure-Reject in LCP and in every network control protocol (RFC 1661
	// s5).
	codeConfigureFirst = 1
	codeConfigureLast  = 4
)

// secretNameTokens are the name tokens that mark an argument as one whose value
// is a secret. A name is split on '-' and '_' and compared token by token, so
// "password-env" and "lac_password" match and "passive" does not.
var secretNameTokens = map[string]struct{}{
	"password": {},
	"passwd":   {},
	"pass":     {},
	"secret":   {},
	"key":      {},
	"token":    {},
	"psk":      {},
}

// isSecretName reports whether word names an argument whose value is a secret.
// Leading '-' and '+' and everything from the first '=' are not part of the
// name.
func isSecretName(word string) bool {
	name := strings.ToLower(strings.TrimLeft(word, "-+"))
	if i := strings.IndexByte(name, '='); i >= 0 {
		name = name[:i]
	}
	for _, token := range strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' }) {
		if _, ok := secretNameTokens[token]; ok {
			return true
		}
	}
	return false
}

// holdsSecretName reports whether one of the parts of word, as white space
// divides it, names an argument whose value is a secret.
func holdsSecretName(word string) bool {
	return slices.ContainsFunc(strings.Fields(word), isSecretName)
}

// RedactArgs returns a copy of args for a log line, with the value of each
// secret argument replaced by Redacted. The input is never changed: it is the
// slice that the child process is started with.
//
// The value of a secret argument is the text after '=' in the same word, or the
// next word when the word has no '='. Every original word is examined as a
// name, including one that was hidden as a value, so "user password password
// hunter2" hides "hunter2". A word that is hidden as a value stays hidden
// whole, because in that position the text before an '=' is part of the secret.
//
// A word with white space in it is a command line of its own, such as the
// value of a pty argument. When one of its parts is the name of a secret, the
// whole word is replaced: where the value ends in such a word is not known, so
// no part of it is printed. The word is then examined as a name like every
// other word.
//
// This is best effort for arguments that an operator wrote: it knows the names
// in secretNameTokens and nothing else about the program that reads the
// arguments. The arguments that this program builds itself contain no secret.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	hidden := make([]bool, len(args))
	for i, word := range args {
		if !hidden[i] && strings.ContainsFunc(word, unicode.IsSpace) && holdsSecretName(word) {
			out[i] = Redacted
			hidden[i] = true
		}
		if !isSecretName(word) {
			continue
		}
		if j := strings.IndexByte(word, '='); j > 0 {
			if !hidden[i] {
				out[i] = word[:j+1] + Redacted
			}
			continue
		}
		if i+1 < len(args) {
			out[i+1] = Redacted
			hidden[i+1] = true
		}
	}
	return out
}

// splitFrame returns the PPP protocol number of a frame and the octets that
// follow the protocol field, for a log line. ok is false, and the protocol is
// not known, when the frame is too short to hold a protocol field.
//
// It is best-effort on purpose. RFC 1661 s2 makes the two forms of the Protocol
// field self-describing -- an odd leading octet is a Protocol-Field-Compressed
// single octet, an even one begins the full pair -- but whether compression is
// in use was agreed between the two PPP peers without telling a relay between
// them. Being wrong here costs a misleading debug field and nothing more, which
// is exactly why no forwarding decision reads it.
func splitFrame(frame []byte) (proto uint16, body []byte, ok bool) {
	b := frame
	if len(b) >= 3 && b[0] == 0xFF && b[1] == 0x03 {
		b = b[2:]
	}
	if len(b) == 0 {
		return 0, nil, false
	}
	if b[0]&1 == 1 {
		return uint16(b[0]), b[1:], true
	}
	if len(b) < 2 {
		return 0, nil, false
	}
	return uint16(b[0])<<8 | uint16(b[1]), b[2:], true
}

// hexHead renders the first hexHeadMax octets of a frame, and appends the total
// length when it leaves the rest out.
func hexHead(frame []byte) string {
	if len(frame) <= hexHeadMax {
		return hex.EncodeToString(frame)
	}
	return fmt.Sprintf("%s...(%d total)", hex.EncodeToString(frame[:hexHeadMax]), len(frame))
}

// FrameFields returns the log fields that describe one PPP frame.
//
// Every frame gets "bytes". A frame that is long enough to hold a protocol
// field gets "proto"; a shorter one has no such field, because its protocol is
// not known. A frame of LCP or of a network control protocol also gets "code",
// and when that code is one of the four Configure codes it gets "hex" with the
// head of the frame: those packets carry the options that the two peers
// negotiate, which is what a link fault is diagnosed from, and no credential.
//
// No other frame has its content printed. PAP, CHAP and EAP frames hold
// credentials. An LCP Protocol-Reject holds a copy of the packet that was
// rejected, which can be a PAP request, and Echo, Discard and Identification
// packets hold free data. Network-layer and Multilink frames hold user data,
// and a Multilink fragment can begin in the middle of a packet.
//
// This is for log lines only. The result is built from the frame and has no
// path back to the frame that is forwarded: a wrong classification withholds
// the hex of a frame or prints the head of one, and it never changes what is
// sent or where.
func FrameFields(frame []byte) []zap.Field {
	fields := []zap.Field{zap.Int("bytes", len(frame))}
	proto, body, ok := splitFrame(frame)
	if !ok {
		return fields
	}
	fields = append(fields, zap.Uint16("proto", proto))
	if proto != protocolLCP && (proto < protocolNCPFirst || proto > protocolNCPLast) {
		return fields
	}
	if len(body) == 0 {
		return fields
	}
	code := body[0]
	fields = append(fields, zap.Uint8("code", code))
	if code >= codeConfigureFirst && code <= codeConfigureLast {
		fields = append(fields, zap.String("hex", hexHead(frame)))
	}
	return fields
}
