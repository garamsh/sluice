package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/garamsh/sluice/internal/core"
)

// The gateway looks each limited name up at its start and again and again after, so that the
// addresses it leads to now, and led to lately, are reached on the ports it lists alone (sluice ADR
// 0026). It resolves through the host's resolvers, as it does a destination.

const (
	// limitedEvery is how long after a lookup the gateway looks a limited name up again, and
	// limitedRetry how long while its addresses are not known.
	limitedEvery = 30 * time.Second
	limitedRetry = 5 * time.Second
)

// DefaultLookupLimited returns name's addresses of network from the host's resolvers. The name is
// asked for as it is, below none of the host's search domains.
func DefaultLookupLimited(ctx context.Context, network, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, name+".")
}

// limitedAt returns why the limited names let no connection for reach go to a on port, and the zero
// refusal when they do. listed is whether a table names the destination.
func (g *Gateway) limitedAt(a netip.Addr, port uint16, reach core.Reach, listed bool) refusal {
	switch {
	case reach == core.ReachInternal:
		return refusal{}
	case g.limitedNames.Closes(a, port):
		return limitedPort
	case !listed && !g.limitedNames.AllKnown(g.conf.Now()):
		return limitedUnknown
	}
	return refusal{}
}

// followLimitedNames looks each limited name up now and again until the gateway is closed, each on its
// own, so that a slow one holds up no other.
func (g *Gateway) followLimitedNames() {
	for _, n := range g.conf.LimitedNames {
		g.conns.Go(func() {
			said := ""
			for {
				said = g.findLimited(n.Name(), said)
				wait := limitedEvery
				if said == "unknown" {
					wait = limitedRetry
				}
				select {
				case <-g.ctx.Done():
					return
				case <-g.conf.LimitedWait(wait):
				}
			}
		})
	}
}

// findLimited looks name up, ends the connections its new addresses close, and logs what changed
// since the lookup whose outcome was said: found, failed, or unknown once its addresses are not known.
// It returns this one's.
func (g *Gateway) findLimited(name, said string) string {
	addrs, err := g.lookupLimited(name)
	if g.ctx.Err() != nil {
		return said
	}
	now := g.conf.Now()
	added, found := g.limitedNames.Answer(name, addrs, err == nil, now)
	if len(added) > 0 {
		g.mu.Lock()
		if st := g.state.Load(); st != nil {
			const why = "the destination turned out to be a limited name's address, on a port not open there"
			g.endRevoked(st, why, why)
		}
		g.mu.Unlock()
	}
	known := g.limitedNames.Known(name, now)
	g.metrics.LimitedName(name, known)
	outcome := "found"
	switch {
	case !known:
		outcome = "unknown"
	case !found:
		outcome = "failed"
	}
	attrs := []any{"name", name, "outcome", outcome}
	if len(added) > 0 {
		attrs = append(attrs, "added", added)
	}
	if !found {
		if err == nil {
			err = errors.New("the name has no public address")
		}
		attrs = append(attrs, "err", err)
	}
	switch {
	case outcome == said && len(added) == 0:
	case outcome == "found":
		g.conf.Log.Info("egress limited name", attrs...)
	case outcome == "failed":
		g.conf.Log.Warn("egress limited name", attrs...)
	default:
		g.conf.Log.Error("egress limited name", append(attrs, "reason", "every public destination no hosts name is refused until the name is found")...)
	}
	return outcome
}

// lookupLimited returns name's addresses, of IPv4 and IPv6, and an error when either was not
// answered: a family the name has no address of is answered.
func (g *Gateway) lookupLimited(name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	defer cancel()
	networks := [...]string{"ip4", "ip6"}
	var found [len(networks)][]netip.Addr
	var errs [len(networks)]error
	var both sync.WaitGroup
	for i, network := range networks {
		both.Go(func() {
			found[i], errs[i] = g.conf.LookupLimited(ctx, network, name)
			if noAddress(errs[i]) {
				errs[i] = nil
			}
		})
	}
	both.Wait()
	return append(found[0], found[1]...), errors.Join(errs[:]...)
}

// noAddress reports whether err, a lookup's of one family, answers that the name has no address of it.
// The resolver says so with a *net.AddrError when it was given addresses of the other family alone, as
// by a hosts file that lists the name with an IPv4 address.
func noAddress(err error) bool {
	if d, ok := errors.AsType[*net.DNSError](err); ok {
		return d.IsNotFound
	}
	_, ok := errors.AsType[*net.AddrError](err)
	return ok
}
