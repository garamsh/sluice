package gateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"

	"github.com/garamsh/sluice/internal/core"
)

// SkipAddressCheck turns g's address check off, so that a test shows a destination answers before it
// shows the check refuses it. It is called before g is given a table.
func (g *Gateway) SkipAddressCheck() {
	g.checkAddress = func(netip.Addr, core.Networks, core.Reach) error { return nil }
}

// Dial is the dial g makes to an address its check admitted: Config.Dial or its default.
func (g *Gateway) Dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return g.conf.Dial(ctx, to)
}

// Held returns how many connections and how many DNS queries g holds for the workspace id, so that a
// test waits for the gateway to have taken what it sent.
func (g *Gateway) Held(id string) (conns, queries int) {
	g.holding.mu.Lock()
	defer g.holding.mu.Unlock()
	return g.holding.counts[id], g.holding.queries[id]
}

// HeldBodies returns how many bytes of requests' bodies g holds for the workspace id.
func (g *Gateway) HeldBodies(id string) int {
	g.holding.mu.Lock()
	defer g.holding.mu.Unlock()
	return g.holding.bodies[id]
}

// LogLimited writes the lines of what was above a limit that g still gathers.
func (g *Gateway) LogLimited() { g.logEveryLimited() }

// TakeTurn runs read once the workspace id has a turn to have a body of size bytes read, or returns
// false when ctx is done first.
func (g *Gateway) TakeTurn(ctx context.Context, id string, size int, read func()) bool {
	return g.turnsFor(size).take(ctx, id, read)
}

// BeforeDial has g call do before its next dials. It is called before a connection is made.
func (g *Gateway) BeforeDial(do func()) {
	dial := g.conf.Dial
	g.conf.Dial = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		do()
		return dial(ctx, to)
	}
}

// SentBody returns a reader of body as a request that carries it is sent, and what frees the body.
func SentBody(body string) (io.Reader, func()) {
	b := &llmBody{o: newHolding(1, 1, 1), b: []byte(body)}
	return b.reader(), b.free
}

// ModelAPITransport returns the transport c, an LLMClient, sends the requests of one secret by.
func ModelAPITransport(c *http.Client) *http.Transport {
	return c.Transport.(*modelAPIs).of(core.SecretRef{})
}

// ForSecret returns ctx for a request an LLMClient sends for secret.
func ForSecret(ctx context.Context, secret core.SecretRef) context.Context {
	return context.WithValue(ctx, forSecret{}, secret)
}
