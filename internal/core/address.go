package core

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Reach is how far a destination may lead: to public addresses alone, or inside as well.
type Reach int

const (
	// ReachPublic admits public addresses alone.
	ReachPublic Reach = iota
	// ReachInternal admits private addresses and those of Networks.Forbidden too, for a destination
	// the caller listed as internal and for a model API at the LLM listener (sluice ADR 0019).
	ReachInternal
)

// Networks are the addresses the address check knows of where the gateway runs: Own, the host's own;
// Neighbours, the networks the host's interfaces are in; Workspaces, the prefixes the workspaces' own
// addresses are in, on this host and others; and Forbidden, the caller's other ranges. FakeIP is the
// part of FakeIPs the check admits, which the caller sets only for a destination named in a table
// (sluice ADR 0024). Set are the addresses set for the destination, of those ReachInternal alone admits.
// Service is the one address of Own that ReachInternal admits, the zero Addr for none: a host service
// the connection is for (sluice ADR 0037).
type Networks struct {
	Own        []netip.Addr
	Neighbours []netip.Prefix
	Workspaces []netip.Prefix
	Forbidden  []netip.Prefix
	FakeIP     netip.Prefix
	Set        Addresses
	Service    netip.Addr
}

// Addresses are the addresses that are set for a destination: nil admits every one, and an empty one
// none (sluice ADR 0028).
type Addresses []netip.Prefix

// NewAddresses returns the Addresses of ps, never nil. A prefix of IPv4 addresses inside IPv6 ones is
// held as the prefix of the IPv4 ones.
func NewAddresses(ps []netip.Prefix) Addresses {
	out := make(Addresses, len(ps))
	for i, p := range ps {
		if v4 := plainV4(p.Addr()); v4 != p.Addr() && p.Bits() >= 96 {
			p = netip.PrefixFrom(v4, p.Bits()-96)
		}
		out[i] = p
	}
	return out
}

// Admit reports whether a is one of s, an IPv4 address inside an IPv6 one by the IPv4 address.
func (s Addresses) Admit(a netip.Addr) bool {
	a = plainV4(a)
	return s == nil || slices.ContainsFunc(s, func(p netip.Prefix) bool { return p.Contains(a) })
}

// ErrNotSet is CheckAddress's error for an address that n's Set alone refuses.
var ErrNotSet = errors.New("the address is not set for the destination")

// FakeIPs is the range a VPN or a proxy on a PC answers names from in place of their addresses:
// IPv4's benchmarking range.
var FakeIPs = netip.MustParsePrefix("198.18.0.0/15")

// Neighbours returns the network of an interface whose address and prefix length are p, and false
// for a length no network has, below 8 in IPv4 or 16 in IPv6: one such as 0.0.0.0/0 is a mistake
// that would refuse every address there is.
func Neighbours(p netip.Prefix) (netip.Prefix, bool) {
	widest := 8
	if p.Addr().Is6() {
		widest = 16
	}
	return p.Masked(), p.Bits() >= widest
}

// addressRange is a range the address check refuses, and what a refusal calls it.
type addressRange struct {
	prefix netip.Prefix
	name   string
}

// closed are the ranges no Reach admits: IPv4's that are not global unicast, and the ranges of
// IANA's special-purpose registries that are not globally reachable
// (https://www.iana.org/assignments/iana-ipv4-special-registry,
// https://www.iana.org/assignments/iana-ipv6-special-registry), with 6to4 and Teredo, whose IPv4 end
// cannot be checked. 192.0.0.0/24 and 2001::/23 are refused whole, with the anycast and
// infrastructure addresses in them that the registries do call reachable. IPv6 outside global6 is
// refused with no entry here.
var closed = []addressRange{
	{netip.MustParsePrefix("0.0.0.0/8"), "this network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation"},
	{netip.MustParsePrefix("192.88.99.0/24"), "6to4 relay anycast"},
	{FakeIPs, "benchmarking"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved or broadcast"},
	{netip.MustParsePrefix("2001::/23"), "IETF protocol assignments, Teredo among them"},
	{netip.MustParsePrefix("2001:db8::/32"), "documentation"},
	{netip.MustParsePrefix("2002::/16"), "6to4"},
	{netip.MustParsePrefix("3fff::/20"), "documentation"},
}

// metadata are the clouds' own services at addresses the other tables would admit, for a public
// destination or an internal one. No Reach admits them.
var metadata = []netip.Prefix{
	// https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16
	netip.MustParsePrefix("168.63.129.16/32"),
	// https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata/
	netip.MustParsePrefix("100.100.100.200/32"),
	// AWS: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html, and
	// https://docs.aws.amazon.com/whitepapers/latest/ipv6-on-aws/supporting-amazon-vpc-services.html
	// for its other services beside it.
	netip.MustParsePrefix("fd00:ec2::/32"),
	// Google Cloud: https://docs.cloud.google.com/compute/docs/metadata/querying-metadata
	netip.MustParsePrefix("fd20:ce::254/128"),
	// Oracle Cloud: https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm
	netip.MustParsePrefix("fd00:c1::a9fe:a9fe/128"),
	// https://www.scaleway.com/en/docs/instances/how-to/use-cloud-init/
	netip.MustParsePrefix("fd00:42::42/128"),
	// Akamai: https://techdocs.akamai.com/cloud-computing/docs/metadata-service-api
	netip.MustParsePrefix("fd00:a9fe:a9fe::1/128"),
}

// uniqueLocal is IPv6's private range.
var uniqueLocal = netip.MustParsePrefix("fc00::/7")

// nat64 is NAT64's well-known prefix (RFC 6052), whose addresses carry an IPv4 address in their last
// 32 bits. Its local-use range, 64:ff9b:1::/48 (RFC 8215), is refused, since where an address there
// carries its IPv4 address depends on the prefix length each translator chose.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// global6 are the IPv6 ranges a public address is in: global unicast (RFC 4291) and nat64.
var global6 = []netip.Prefix{netip.MustParsePrefix("2000::/3"), nat64}

// private are the ranges only ReachInternal admits.
var private = []addressRange{
	{netip.MustParsePrefix("10.0.0.0/8"), "private"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private"},
	{netip.MustParsePrefix("100.64.0.0/10"), "shared address space"},
	{uniqueLocal, "unique local"},
}

// CheckAddress refuses an address a destination of reach may not be at, so that no name and no
// literal address leads through the gateway to its host, to another workspace or to the network it
// stands in (sluice ADR 0019). For every reach it refuses the closed ranges, IPv6 that is neither
// global6 nor unique local, the metadata services, n's Own and n's Workspaces; for ReachPublic, the
// private ranges, n's Neighbours and n's Forbidden as well, and for ReachInternal those of them that
// n's Set does not admit, with ErrNotSet. An IPv4 address mapped into IPv6 is
// checked as the IPv4 address, and one in nat64 both as it is and as the IPv4 address it carries.
// An address in both n's FakeIP and FakeIPs is admitted though FakeIPs is closed and though it is
// on a network of the host's, as a VPN's own interface is; nat64 carries none.
func CheckAddress(a netip.Addr, n Networks, reach Reach) error {
	a = plain(a)
	if !a.IsValid() {
		return errors.New("no address")
	}
	if err := n.check(a, reach); err != nil {
		return err
	}
	if v4 := plainV4(a); v4 != a {
		n.FakeIP = netip.Prefix{}
		if err := n.check(v4, reach); err != nil {
			return fmt.Errorf("%v carries an IPv4 address: %w", a, err)
		}
	}
	return nil
}

// CheckHostService refuses an address that no host service may be: one no destination may be at,
// whatever lists it, as a loopback, link-local or metadata address, and listen, the address the gateway
// listens at (sluice ADR 0037).
func CheckHostService(a, listen netip.Addr) error {
	if err := CheckAddress(a, Networks{}, ReachInternal); err != nil {
		return err
	}
	if plain(a) == listen {
		return fmt.Errorf("%v is the gateway's listen address", a)
	}
	return nil
}

// check is CheckAddress of one form of an address, which is plain.
func (n Networks) check(a netip.Addr, reach Reach) error {
	inside := func(p netip.Prefix) bool { return p.Contains(a) }
	if a.Is6() && !uniqueLocal.Contains(a) && !slices.ContainsFunc(global6, inside) {
		return fmt.Errorf("%v is not a global unicast address", a)
	}
	if slices.ContainsFunc(metadata, inside) {
		return fmt.Errorf("%v is a cloud's metadata or platform service", a)
	}
	fake := FakeIPs.Contains(a) && n.FakeIP.Contains(a)
	for _, r := range closed {
		if r.prefix.Contains(a) && !fake {
			return fmt.Errorf("%v is %s", a, r.name)
		}
	}
	for _, o := range n.Own {
		if plain(o) == a && (reach != ReachInternal || a != n.Service) {
			return fmt.Errorf("%v is the host's own", a)
		}
	}
	for _, p := range n.Workspaces {
		if p.Contains(a) {
			return fmt.Errorf("%v is a workspace's, inside %v", a, p)
		}
	}
	err := n.public(a, fake)
	if reach == ReachInternal && err != nil {
		if fake || n.Set.Admit(a) {
			return nil
		}
		return fmt.Errorf("%v: %w", a, ErrNotSet)
	}
	return err
}

// public refuses an address ReachInternal alone admits. fake is whether n's FakeIP admits it.
func (n Networks) public(a netip.Addr, fake bool) error {
	for _, r := range private {
		if r.prefix.Contains(a) {
			return fmt.Errorf("%v is %s", a, r.name)
		}
	}
	for _, p := range n.Neighbours {
		if p.Contains(a) && !fake {
			return fmt.Errorf("%v is on a network of the host's, %v", a, p)
		}
	}
	for _, p := range n.Forbidden {
		if p.Contains(a) {
			return fmt.Errorf("%v is inside %v", a, p)
		}
	}
	return nil
}

// plain returns a without its zone, and as IPv4 when it is mapped into IPv6.
func plain(a netip.Addr) netip.Addr { return a.WithZone("").Unmap() }

// AddressRefusal is a connection the address check refused, with its reason, which names no secret:
// the gateway's dialer returns it when a token provider's or a model API's address may not be
// reached, and the adapters that dial through it record the reason.
// NotSet are the addresses ErrNotSet refused, when that is the reason.
type AddressRefusal struct {
	Reason string
	NotSet []netip.Addr
}

func (e *AddressRefusal) Error() string { return e.Reason }
