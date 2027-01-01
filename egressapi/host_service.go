package egressapi

import (
	"fmt"
	"net/netip"
	"slices"
)

// CheckHostService returns the address s, one entry of a Table's HostServices, is, or refuses it as a
// gateway that listens at listen, the Table's Listen, does (sluice ADR 0037). It refuses s unless it
// is "<address>:<port>" as ParseHost takes an address; an address no destination may be at, whatever
// lists it, as a loopback, link-local or metadata address; and listen itself. A private address
// passes. A zero listen skips the comparison with the listen address alone. It does not check the rest
// of the table, nor how many HostServices there are.
func CheckHostService(s string, listen netip.Addr) (netip.AddrPort, error) {
	at, err := parseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	a := at.Addr()
	if err := checkServiceAddress(a); err != nil {
		return netip.AddrPort{}, err
	}
	if nat64.Contains(a) {
		b := a.As16()
		if err := checkServiceAddress(netip.AddrFrom4([4]byte(b[12:]))); err != nil {
			return netip.AddrPort{}, fmt.Errorf("%v carries an IPv4 address: %w", a, err)
		}
	}
	if a == listen {
		return netip.AddrPort{}, fmt.Errorf("%v is the gateway's listen address", a)
	}
	return at, nil
}

// The ranges below are also in internal/core/address.go, which the gateway checks a destination by:
// change both, which internal/gateway/host_service_ranges_test.go holds to each other.

// uniqueLocal is IPv6's private range.
var uniqueLocal = netip.MustParsePrefix("fc00::/7")

// nat64 is NAT64's well-known prefix (RFC 6052), whose addresses carry an IPv4 address in their last
// 32 bits.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// global6 are the IPv6 ranges a public address is in.
var global6 = []netip.Prefix{netip.MustParsePrefix("2000::/3"), nat64}

// closed are the ranges no destination may be at, and what a refusal calls each.
var closed = []struct {
	prefix netip.Prefix
	name   string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "this network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation"},
	{netip.MustParsePrefix("192.88.99.0/24"), "6to4 relay anycast"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved or broadcast"},
	{netip.MustParsePrefix("2001::/23"), "IETF protocol assignments, Teredo among them"},
	{netip.MustParsePrefix("2001:db8::/32"), "documentation"},
	{netip.MustParsePrefix("2002::/16"), "6to4"},
	{netip.MustParsePrefix("3fff::/20"), "documentation"},
}

// metadata are the clouds' own services at addresses the other ranges would admit.
var metadata = []netip.Prefix{
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("fd00:ec2::/32"),
	netip.MustParsePrefix("fd20:ce::254/128"),
	netip.MustParsePrefix("fd00:c1::a9fe:a9fe/128"),
	netip.MustParsePrefix("fd00:42::42/128"),
	netip.MustParsePrefix("fd00:a9fe:a9fe::1/128"),
}

// checkServiceAddress refuses one form of a host service's address.
func checkServiceAddress(a netip.Addr) error {
	inside := func(p netip.Prefix) bool { return p.Contains(a) }
	if a.Is6() && !uniqueLocal.Contains(a) && !slices.ContainsFunc(global6, inside) {
		return fmt.Errorf("%v is not a global unicast address", a)
	}
	if slices.ContainsFunc(metadata, inside) {
		return fmt.Errorf("%v is a cloud's metadata or platform service", a)
	}
	for _, r := range closed {
		if r.prefix.Contains(a) {
			return fmt.Errorf("%v is %s", a, r.name)
		}
	}
	return nil
}
