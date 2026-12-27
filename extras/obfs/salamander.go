package obfs

import (
	"encoding/binary"
	"fmt"
	randv2 "math/rand/v2"
	"net"

	"golang.org/x/crypto/blake2b"
)

const (
	smPSKMinLen = 4
	smSaltLen   = 8
	smKeyLen    = blake2b.Size256

	// Most PSKs fit in this stack buffer. Longer PSKs fall back to a heap allocation.
	smKeyInputStackMax = 128
)

var _ obfuscator = (*salamanderObfuscator)(nil)

var ErrPSKTooShort = fmt.Errorf("PSK must be at least %d bytes", smPSKMinLen)

// salamanderObfuscator is an obfuscator that obfuscates each packet with
// the BLAKE2b-256 hash of a pre-shared key combined with a random salt.
// Packet format: [8-byte salt][payload]
type salamanderObfuscator struct {
	PSK []byte
}

func newSalamanderObfuscator(psk []byte) (*salamanderObfuscator, error) {
	if len(psk) < smPSKMinLen {
		return nil, ErrPSKTooShort
	}
	pskCopy := append([]byte(nil), psk...)
	return &salamanderObfuscator{
		PSK: pskCopy,
	}, nil
}

// WrapPacketConnSalamander wraps conn with Salamander obfuscation: each
// outbound packet is XOR'd with BLAKE2b-256(PSK || random salt) and the
// 8-byte salt is prepended on the wire.
func WrapPacketConnSalamander(conn net.PacketConn, psk []byte) (net.PacketConn, error) {
	ob, err := newSalamanderObfuscator(psk)
	if err != nil {
		return nil, err
	}
	return wrapPacketConn(conn, ob), nil
}

func (o *salamanderObfuscator) Obfuscate(in, out []byte) int {
	outLen := len(in) + smSaltLen
	if len(out) < outLen {
		return 0
	}
	// The salt only needs to be unique per packet. math/rand/v2's top-level
	// generator is lock-free and safe for concurrent use.
	binary.LittleEndian.PutUint64(out[:smSaltLen], randv2.Uint64())
	key := o.key(out[:smSaltLen])
	xorKey(out[smSaltLen:outLen], in, &key)
	return outLen
}

func (o *salamanderObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - smSaltLen
	if outLen <= 0 || len(out) < outLen {
		return 0
	}
	key := o.key(in[:smSaltLen])
	xorKey(out[:outLen], in[smSaltLen:], &key)
	return outLen
}

// key derives the per-packet XOR key BLAKE2b-256(PSK || salt).
// It is safe for concurrent use: no shared mutable state is touched.
func (o *salamanderObfuscator) key(salt []byte) [smKeyLen]byte {
	n := len(o.PSK) + smSaltLen
	var stackBuf [smKeyInputStackMax]byte
	var buf []byte
	if n <= len(stackBuf) {
		buf = stackBuf[:n]
	} else {
		buf = make([]byte, n)
	}
	copy(buf, o.PSK)
	copy(buf[len(o.PSK):], salt[:smSaltLen])
	return blake2b.Sum256(buf)
}

// xorKey XORs src with the 32-byte key repeated, writing to dst.
// len(dst) must be >= len(src).
func xorKey(dst, src []byte, key *[smKeyLen]byte) {
	k0 := binary.LittleEndian.Uint64(key[0:8])
	k1 := binary.LittleEndian.Uint64(key[8:16])
	k2 := binary.LittleEndian.Uint64(key[16:24])
	k3 := binary.LittleEndian.Uint64(key[24:32])
	for len(src) >= 32 {
		_ = dst[31]
		_ = src[31]
		binary.LittleEndian.PutUint64(dst[0:8], binary.LittleEndian.Uint64(src[0:8])^k0)
		binary.LittleEndian.PutUint64(dst[8:16], binary.LittleEndian.Uint64(src[8:16])^k1)
		binary.LittleEndian.PutUint64(dst[16:24], binary.LittleEndian.Uint64(src[16:24])^k2)
		binary.LittleEndian.PutUint64(dst[24:32], binary.LittleEndian.Uint64(src[24:32])^k3)
		dst = dst[32:]
		src = src[32:]
	}
	for i := range src {
		dst[i] = src[i] ^ key[i]
	}
}
