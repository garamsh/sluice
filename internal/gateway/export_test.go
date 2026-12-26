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
