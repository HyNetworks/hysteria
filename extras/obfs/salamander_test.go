package obfs

import (
	"bytes"
	"crypto/rand"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func BenchmarkSalamanderObfuscator_Obfuscate(b *testing.B) {
	o, _ := newSalamanderObfuscator([]byte("average_password"))
	in := make([]byte, 1200)
	_, _ = rand.Read(in)
	out := make([]byte, 2048)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		o.Obfuscate(in, out)
	}
}

func BenchmarkSalamanderObfuscator_Deobfuscate(b *testing.B) {
	o, _ := newSalamanderObfuscator([]byte("average_password"))
	in := make([]byte, 1200)
	_, _ = rand.Read(in)
	out := make([]byte, 2048)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		o.Deobfuscate(in, out)
	}
}

func TestSalamanderObfuscator(t *testing.T) {
	o, _ := newSalamanderObfuscator([]byte("average_password"))
	in := make([]byte, 1200)
	oOut := make([]byte, 2048)
	dOut := make([]byte, 2048)
	for i := 0; i < 1000; i++ {
		_, _ = rand.Read(in)
		n := o.Obfuscate(in, oOut)
		assert.Equal(t, len(in)+smSaltLen, n)
		n = o.Deobfuscate(oOut[:n], dOut)
		assert.Equal(t, len(in), n)
		assert.Equal(t, in, dOut[:n])
	}
}

func TestSalamanderObfuscatorConcurrent(t *testing.T) {
	// Cover both the stack-buffer and heap-allocation key input paths.
	psks := [][]byte{[]byte("average_password"), bytes.Repeat([]byte{'k'}, 256)}
	for _, psk := range psks {
		o, err := newSalamanderObfuscator(psk)
		if !assert.NoError(t, err) {
			continue
		}
		const goroutines = 8
		const iterations = 200
		var wg sync.WaitGroup
		for g := 0; g < goroutines; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				in := make([]byte, 1200)
				oOut := make([]byte, 2048)
				dOut := make([]byte, 2048)
				for i := 0; i < iterations; i++ {
					if _, err := rand.Read(in); !assert.NoError(t, err) {
						return
					}
					n := o.Obfuscate(in, oOut)
					assert.Equal(t, len(in)+smSaltLen, n)
					n = o.Deobfuscate(oOut[:n], dOut)
					assert.Equal(t, len(in), n)
					assert.Equal(t, in, dOut[:n])
				}
			}()
		}
		wg.Wait()
	}
}
