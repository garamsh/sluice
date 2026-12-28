package gateway

import (
	"net/netip"
	"slices"
)

// followHostAddrs reads Config.HostAddrs at the start and at each HostAddrsTick, and ends the open
// connections to an address that became one of the host's or of its networks' (sluice ADR 0031). While
// the addresses cannot be read it ends none: a new connection is refused then.
func (g *Gateway) followHostAddrs() {
	if g.conf.HostAddrsTick == nil {
		return
	}
	g.conns.Go(func() {
		known := true
		for {
			own, err := g.conf.HostAddrs()
			switch {
			case err != nil && known:
				g.conf.Log.Error("egress host addresses", "outcome", "unknown", "err", err, "reason", "every new connection is refused until they are read")
			case err == nil && !known:
				g.conf.Log.Info("egress host addresses", "outcome", "found")
			}
			if known = err == nil; known {
				g.takeHostAddrs(own)
			}
			select {
			case <-g.ctx.Done():
				return
			case <-g.conf.HostAddrsTick:
			}
		}
	})
}

// takeHostAddrs holds the open connections to own from now on.
func (g *Gateway) takeHostAddrs(own []netip.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if was := g.host.Load(); was != nil && slices.Equal(*was, own) {
		return
	}
	g.host.Store(&own)
	if st := g.state.Load(); st != nil {
		const why = "the destination's address became one of the host's, or of a network of the host's"
		g.endRevoked(st, why, why)
	}
}

// hostAddrs are the host's addresses the open connections are held to, none where the gateway does not
// follow them.
func (g *Gateway) hostAddrs() []netip.Prefix {
	if own := g.host.Load(); own != nil {
		return *own
	}
	return nil
}
