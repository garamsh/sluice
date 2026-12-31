package gateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/garamsh/sluice/internal/core"
)

// DefaultDial connects to to over TCP, and refuses an address core.CheckAddress refuses for every
// destination by its kind alone, loopback among them, so that a caller that skipped the check still
// reaches none of them.
func DefaultDial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return dialAdmitting(netip.Prefix{})(ctx, to)
}

// dialAdmitting returns DefaultDial for a gateway whose Config.FakeIP is fake.
func dialAdmitting(fake netip.Prefix) func(context.Context, netip.AddrPort) (net.Conn, error) {
	return func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		if err := core.CheckAddress(to.Addr(), core.Networks{FakeIP: fake}, core.ReachInternal); err != nil {
			return nil, fmt.Errorf("dial %v: %w", to, err)
		}
		d := net.Dialer{KeepAliveConfig: keepAlive}
		return d.DialContext(ctx, "tcp", to.String())
	}
}

// DefaultResolve returns host's addresses from the host's resolvers.
func DefaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// DefaultHostAddrs returns the addresses of the host's interfaces, each with its network's prefix
// length, and on Linux the IPv6 networks that a route alone names beside it.
func DefaultHostAddrs() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	beside, err := routedBeside()
	if err != nil {
		return nil, err
	}
	own := make([]netip.Prefix, 0, len(addrs)+len(beside))
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own = append(own, p)
		}
	}
	return append(own, beside...), nil
}

// networks returns what the address check refuses on the host under rules, and logs once each
// interface whose prefix length no network has: its address alone is refused, not its network.
func (g *Gateway) networks(rules *core.Rules) (core.Networks, error) {
	own, err := g.conf.HostAddrs()
	if err != nil {
		return core.Networks{}, err
	}
	for _, p := range own {
		if _, ok := core.Neighbours(p); ok {
			continue
		}
		if _, logged := g.wide.LoadOrStore(p, true); !logged {
			g.conf.Log.Warn("egress host network", "outcome", "ignored", "interface", p.String(), "reason", "no network is this wide")
		}
	}
	return rules.Networks(own), nil
}

// listenOn returns a Config's Listen that listens at the table's address on port with
// ListenFreebind.
func listenOn(port uint16) func(netip.Addr) (net.Listener, error) {
	return func(addr netip.Addr) (net.Listener, error) {
		return ListenFreebind(netip.AddrPortFrom(addr, port))
	}
}

// ListenFreebind listens for TCP at the IPv4 address ap with IP_FREEBIND, so that it binds the
// host's machine gateway before any tap holds that address and the gateway starts before the
// first Machine. On an OS that has no IP_FREEBIND, as on macOS where the gateway runs on its own
// with sockets alone (mvmd ADR 0124 item 5), it listens with no option.
func ListenFreebind(ap netip.AddrPort) (net.Listener, error) {
	lc := net.ListenConfig{Control: freebind, KeepAliveConfig: keepAlive}
	return lc.Listen(context.Background(), "tcp4", ap.String())
}

// ListenFreebindUDP listens for UDP at the IPv4 address ap as ListenFreebind does for TCP.
func ListenFreebindUDP(ap netip.AddrPort) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: freebind}
	return lc.ListenPacket(context.Background(), "udp4", ap.String())
}
