package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// broadcast is IPv4's limited broadcast address.
var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// CheckAddress refuses an address a destination may not resolve to, so that no name leads through
// the gateway to its host or to another workspace (mvmd ADR 0081 item 3): an address that is
// unspecified, loopback, link-local, multicast or the broadcast address, IPv4 and IPv6 alike, one
// of own, the host's own addresses, or one inside a prefix of forbidden. An IPv4 address mapped
// into IPv6 is checked as the IPv4 address it carries.
func CheckAddress(a netip.Addr, own []netip.Addr, forbidden []netip.Prefix) error {
	a = a.Unmap().WithZone("")
	switch {
	case !a.IsValid():
		return errors.New("no address")
	case a.IsUnspecified():
		return fmt.Errorf("%v is unspecified", a)
	case a.IsLoopback():
		return fmt.Errorf("%v is loopback", a)
	case a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast():
		return fmt.Errorf("%v is link-local", a)
	case a.IsMulticast():
		return fmt.Errorf("%v is multicast", a)
	case a == broadcast:
		return fmt.Errorf("%v is the broadcast address", a)
	}
	for _, o := range own {
		if o.Unmap().WithZone("") == a {
			return fmt.Errorf("%v is the host's own", a)
		}
	}
	for _, p := range forbidden {
		if p.Contains(a) {
			return fmt.Errorf("%v is inside %v", a, p)
		}
	}
	return nil
}

// DefaultDial connects to to over TCP, and refuses an address CheckAddress refuses by its kind
// alone, loopback among them, so that a caller that skipped the check still reaches none of them.
func DefaultDial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	if err := CheckAddress(to.Addr(), nil, nil); err != nil {
		return nil, fmt.Errorf("dial %v: %w", to, err)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", to.String())
}

// DefaultResolve returns host's addresses from the host's resolvers.
func DefaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// DefaultHostAddrs returns the addresses of the host's interfaces.
func DefaultHostAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	own := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own = append(own, p.Addr())
		}
	}
	return own, nil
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
	lc := net.ListenConfig{Control: freebind}
	return lc.Listen(context.Background(), "tcp4", ap.String())
}

// ListenFreebindUDP listens for UDP at the IPv4 address ap as ListenFreebind does for TCP.
func ListenFreebindUDP(ap netip.AddrPort) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: freebind}
	return lc.ListenPacket(context.Background(), "udp4", ap.String())
}
