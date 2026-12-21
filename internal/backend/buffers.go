package backend

import "sync"

// One maximum TLS plaintext record per copy. This halves scratch space
// and clearing work compared with ReverseProxy's default 32 KiB buffer.
const responseBufferSize = 16 << 10

var responseBuffers responseBufferPool

type responseBufferPool struct {
	free sync.Pool
}

func (p *responseBufferPool) Get() []byte {
	if buf, ok := p.free.Get().(*[responseBufferSize]byte); ok {
		return buf[:]
	}
	return make([]byte, responseBufferSize)
}

func (p *responseBufferPool) Put(buf []byte) {
	if cap(buf) != responseBufferSize {
		return
	}
	// Clear the last response before reuse. Pool an array pointer to avoid
	// allocating a slice header on each conversion to any.
	block := (*[responseBufferSize]byte)(buf[:responseBufferSize])
	clear(block[:])
	p.free.Put(block)
}
