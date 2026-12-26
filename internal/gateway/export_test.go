package gateway

import (
	"net/netip"

	"github.com/garamsh/sluice/internal/core"
)

// SkipAddressCheck turns g's address check off, so that a test shows a destination answers before it
// shows the check refuses it. It is called before g is given a table.
func (g *Gateway) SkipAddressCheck() {
	g.checkAddress = func(netip.Addr, core.Networks, core.Reach) error { return nil }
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
