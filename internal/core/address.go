package core

import (
	"errors"
	"fmt"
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

// AddressRefusal is a connection the address check refused, with its reason, which names no secret:
// the gateway's dialer returns it when a token provider's or a model API's address may not be
// reached, and the adapters that dial through it record the reason.
type AddressRefusal struct{ Reason string }

func (e *AddressRefusal) Error() string { return e.Reason }
