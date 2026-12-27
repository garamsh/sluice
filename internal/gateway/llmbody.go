package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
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
	// smallBody is the most bytes of a body that is read in a turn beside the larger ones'.
	smallBody = 1 << 20
	// maxTurns is how many bodies the gateway reads for what they ask at once, small and larger ones
	// each.
	maxTurns = 4
)

var (
	errBodyTooLarge = errors.New("the body is too large")
	errBodiesFull   = errors.New("the workspace's bodies are as many as they may be")
)

// llmBody is the body of a request at the LLM listener, of one the gateway puts a secret in the body
// of, or of one it may send twice, whose bytes count against its workspace until free gives them back.
type llmBody struct {
	o         *holding
	workspace string
	// alone is whether the workspace held no other body when this one's first bytes were counted, so
	// that it is taken whatever the others then take. It is guarded by o's mu, as held is.
	alone bool

	mu   sync.Mutex
	b    []byte
	held int
	// last reads the body for the request it was put in last.
	last *bodyReader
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

// take counts n bytes more, and returns false when the workspace may not hold them: more than it may
// together, unless the body came alone and is no larger than the largest request.
func (b *llmBody) take(n int) bool {
	b.o.mu.Lock()
	defer b.o.mu.Unlock()
	b.alone = b.alone || b.o.bodies[b.workspace] == 0
	if !(b.alone && b.held+n <= maxLLMBody+1) && b.o.bodies[b.workspace]+n > b.o.maxBodies {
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

// replace puts in old's place in the body, for each pair old and new of pairs, new, and returns false
// when the workspace may not hold what that adds.
func (b *llmBody) replace(pairs []string) bool {
	size := len(b.b)
	for i := 0; i+1 < len(pairs); i += 2 {
		size += bytes.Count(b.b, []byte(pairs[i])) * max(0, len(pairs[i+1])-len(pairs[i]))
	}
	if size > b.held && !b.take(size-b.held) {
		return false
	}
	out := bytes.NewBuffer(make([]byte, 0, size))
	_, _ = strings.NewReplacer(pairs...).WriteString(out, string(b.b))
	b.b = out.Bytes()
	return true
}

// freeSent is free for a body whose last request was sent whole, which needs it no more.
func (b *llmBody) freeSent() {
	b.mu.Lock()
	sent := b.last != nil && b.last.sent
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
	req.Body, req.ContentLength, req.TransferEncoding = http.NoBody, int64(size), nil
	req.Header.Del("Content-Length")
	again := func() (io.ReadCloser, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.last = &bodyReader{b: b, size: size, sent: size == 0}
		return io.NopCloser(b.last), nil
	}
	body, _ := again()
	if size != 0 {
		req.Body, req.GetBody = body, again
	}
}

// bodyReader reads an llmBody of size bytes.
type bodyReader struct {
	b        *llmBody
	at, size int
	// sent is whether it was read to its end. It is guarded by b's mu.
	sent bool
}

func (r *bodyReader) Read(p []byte) (int, error) {
	r.b.mu.Lock()
	defer r.b.mu.Unlock()
	if r.sent {
		// The transport looks once more after the last byte, when the body may be freed already. An error
		// then would cost the connection its next request.
		return 0, io.EOF
	}
	if len(r.b.b) != r.size {
		return 0, errors.New("the body is gone")
	}
	n := copy(p, r.b.b[r.at:])
	if r.at += n; r.at == r.size {
		r.sent = true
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

// turnsFor returns the turns a body of size bytes is read in.
func (g *Gateway) turnsFor(size int) *turns {
	if size <= smallBody {
		return g.smallTurns
	}
	return g.turns
}
