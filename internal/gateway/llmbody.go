package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
)

const (
	// maxLLMBody bounds a request the LLM listener reads to find its model; a larger one is refused
	// 413.
	maxLLMBody = 32 << 20
	// DefaultMaxLLMBodies is how many bytes of requests' bodies a workspace may have the gateway hold
	// at once, Config's MaxLLMBodies when it is 0.
	DefaultMaxLLMBodies = 128 << 20
	// firstBuffer is what the gateway takes for a body before it knows its size.
	firstBuffer = 64 << 10
	// maxTurns is how many bodies the gateway reads for what they ask at once.
	maxTurns = 4
)

var (
	errBodyTooLarge = errors.New("the body is too large")
	errBodiesFull   = errors.New("the workspace's bodies are as many as they may be")
)

// llmBody is the body of a request at the LLM listener, or of one the gateway may send twice, whose
// bytes count against its workspace until free gives them back.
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

// readBody reads a body of at most limit bytes from r for workspace. With errBodyTooLarge,
// errBodiesFull when the workspace would hold more than it may, or r's error, it returns the part
// it read. The caller frees the body either way.
func (o *holding) readBody(r io.Reader, workspace string, limit int) (*llmBody, error) {
	b := &llmBody{o: o, workspace: workspace}
	for {
		if len(b.b) == cap(b.b) {
			if len(b.b) > limit {
				return b, errBodyTooLarge
			}
			size := min(max(2*cap(b.b), firstBuffer), limit+1)
			if !b.take(size - b.held) {
				return b, errBodiesFull
			}
			grown := make([]byte, len(b.b), size)
			copy(grown, b.b)
			b.b = grown
		}
		n, err := r.Read(b.b[len(b.b):cap(b.b)])
		b.b = b.b[:len(b.b)+n]
		if err == io.EOF && len(b.b) <= limit {
			return b, nil
		}
		if err != nil && err != io.EOF {
			return b, err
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

// reader returns a reader of the whole body from its start.
func (b *llmBody) reader() io.Reader { return &bodyReader{b: b, size: len(b.b)} }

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

// turns bounds how many bodies the gateway reads for what they ask at once. A workspace has one turn
// at a time, and only one of its requests waits beside the other workspaces', so however many it
// sends, another's waits for one body of it at most.
type turns struct {
	all chan struct{}
	mu  sync.Mutex
	// each has the workspaces with a request that has or waits for a turn.
	each map[string]*turn
}

type turn struct {
	one      chan struct{}
	requests int
}

func newTurns() *turns {
	return &turns{all: make(chan struct{}, maxTurns), each: map[string]*turn{}}
}

// take runs read once workspace has a turn, or returns false when ctx is done first.
func (t *turns) take(ctx context.Context, workspace string, read func()) bool {
	t.mu.Lock()
	own := t.each[workspace]
	if own == nil {
		own = &turn{one: make(chan struct{}, 1)}
		t.each[workspace] = own
	}
	own.requests++
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if own.requests--; own.requests == 0 {
			delete(t.each, workspace)
		}
	}()
	for _, slots := range []chan struct{}{own.one, t.all} {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-ctx.Done():
			return false
		}
	}
	read()
	return true
}
