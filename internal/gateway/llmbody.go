package gateway

import (
	"errors"
	"io"
	"net/http"
	"sync"
)

const (
	// maxLLMBody bounds a request the LLM listener reads to find its model; a larger one is refused
	// 413.
	maxLLMBody = 32 << 20
	// DefaultMaxLLMBodies is how many bytes of requests' bodies a workspace may have the LLM listener
	// hold at once, Config's MaxLLMBodies when it is 0.
	DefaultMaxLLMBodies = 128 << 20
	// firstBuffer is what the gateway takes for a body before it knows its size.
	firstBuffer = 64 << 10
)

var (
	errBodyTooLarge = errors.New("the body is too large")
	errBodiesFull   = errors.New("the workspace's bodies are as many as they may be")
)

// llmBody is the body of a request at the LLM listener, whose memory counts against its workspace
// until free gives it back.
type llmBody struct {
	o         *holding
	workspace string
	// alone is whether the workspace held no other body when this one's first bytes were counted, so
	// that it is taken whatever the others then take. It is guarded by o's mu, as held is.
	alone bool

	mu   sync.Mutex
	b    []byte
	held int
	// sent is whether a reader of the body has read it to its end.
	sent bool
}

// readBody reads a body of at most maxLLMBody bytes from r for workspace, or returns errBodyTooLarge,
// errBodiesFull when the workspace would hold more than it may, or r's error.
func (o *holding) readBody(r io.Reader, workspace string) (*llmBody, error) {
	b := &llmBody{o: o, workspace: workspace}
	for {
		if len(b.b) == cap(b.b) {
			if len(b.b) > maxLLMBody {
				b.free()
				return nil, errBodyTooLarge
			}
			size := min(max(2*cap(b.b), firstBuffer), maxLLMBody+1)
			if !b.take(size - b.held) {
				b.free()
				return nil, errBodiesFull
			}
			grown := make([]byte, len(b.b), size)
			copy(grown, b.b)
			b.b = grown
		}
		n, err := r.Read(b.b[len(b.b):cap(b.b)])
		b.b = b.b[:len(b.b)+n]
		if err == io.EOF && len(b.b) <= maxLLMBody {
			return b, nil
		}
		if err != nil && err != io.EOF {
			b.free()
			return nil, err
		}
	}
}

// take counts n bytes more, and returns false when the workspace may not hold them.
func (b *llmBody) take(n int) bool {
	b.o.mu.Lock()
	defer b.o.mu.Unlock()
	b.alone = b.alone || b.o.bodies[b.workspace] == 0
	if !b.alone && b.o.bodies[b.workspace]+n > b.o.maxBodies {
		return false
	}
	b.o.bodies[b.workspace] += n
	b.held += n
	return true
}

// free drops the body and gives its bytes back, once.
func (b *llmBody) free() {
	b.mu.Lock()
	b.b = nil
	b.mu.Unlock()
	b.o.mu.Lock()
	defer b.o.mu.Unlock()
	if b.o.bodies[b.workspace] -= b.held; b.o.bodies[b.workspace] == 0 {
		delete(b.o.bodies, b.workspace)
	}
	b.held = 0
}

// freeSent is free for a body that was sent whole, which its request needs no more.
func (b *llmBody) freeSent() {
	b.mu.Lock()
	sent := b.sent
	b.mu.Unlock()
	if sent {
		b.free()
	}
}

// putIn makes b the body of req, which may read it again from its start for a second connection.
func (b *llmBody) putIn(req *http.Request) {
	size := len(b.b)
	if size == 0 {
		b.sent = true
		return
	}
	req.ContentLength = int64(size)
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(&bodyReader{b: b, size: size}), nil }
	req.Body, _ = req.GetBody()
}

// bodyReader reads an llmBody of size bytes.
type bodyReader struct {
	b        *llmBody
	at, size int
}

func (r *bodyReader) Read(p []byte) (int, error) {
	r.b.mu.Lock()
	defer r.b.mu.Unlock()
	if len(r.b.b) != r.size {
		return 0, errors.New("the body is gone")
	}
	n := copy(p, r.b.b[r.at:])
	if r.at += n; r.at == r.size {
		r.b.sent = true
		return n, io.EOF
	}
	return n, nil
}
