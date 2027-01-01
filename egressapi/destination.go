package egressapi

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// DefaultPort is the port of a destination host that names none (mvmd ADR 0081 item 3).
const DefaultPort uint16 = 443

// MaxHosts is the most destination hosts a workspace names, as many as a Machine's gatewayHosts
// may hold.
const MaxHosts = 256

// label is a DNS label as the Machine API takes one: lowercase letters, digits and inner hyphens.
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Destination is one destination host of a workspace, parsed: a name, whether a leading "*."
// widened it to every name one or more labels below it, and its port; or an IP address and its port,
// with no name.
type Destination struct {
	addr     netip.Addr
	name     string
	wildcard bool
	port     uint16
}

// ParseDestination takes a destination host as the Machine API's gatewayHosts hold one: a
// lowercase DNS name of 253 characters at most whose last label is not all digits, so that it is
// no address, optionally led by "*." and followed by ":<port>", 1 to 65535 without a leading
// zero. A host without a port is DefaultPort. This is the grammar of machineapi.CheckGatewayHost,
// stated again here because the gateway imports no API but this one.
func ParseDestination(s string) (Destination, error) {
	name, port, hasPort := strings.Cut(s, ":")
	d := Destination{port: DefaultPort}
	if hasPort {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
			return Destination{}, fmt.Errorf("%q has no port of 1 to 65535", s)
		}
		d.port = uint16(p)
	}
	d.name, d.wildcard = strings.CutPrefix(name, "*.")
	if !isName(d.name) {
		return Destination{}, fmt.Errorf("%q is not a lowercase DNS name of 253 characters at most, optionally led by \"*.\"", s)
	}
	if strings.Trim(d.name[strings.LastIndexByte(d.name, '.')+1:], "0123456789") == "" {
		return Destination{}, fmt.Errorf("%q ends in a label of digits alone, as an address does", s)
	}
	return d, nil
}

// ParseHost takes a destination of a workspace's or a secret's Hosts: one ParseDestination takes, or
// an IP address with its port, "192.0.2.7:5432" or "[2001:db8::7]:5432", in the form netip writes, with
// no zone and not an IPv4 one mapped into IPv6 (sluice ADR 0029, 0037).
func ParseHost(s string) (Destination, error) {
	if _, err := netip.ParseAddrPort(s); err != nil {
		return ParseDestination(s)
	}
	at, err := parseAddrPort(s)
	if err != nil {
		return Destination{}, err
	}
	return Destination{addr: at.Addr(), port: at.Port()}, nil
}

// parseAddrPort takes an IP address with its port, as ParseHost has it.
func parseAddrPort(s string) (netip.AddrPort, error) {
	at, err := netip.ParseAddrPort(s)
	if err != nil || at.Port() == 0 || at.Addr().Zone() != "" || at.Addr().Is4In6() || at.String() != s {
		return netip.AddrPort{}, fmt.Errorf("%q is not an IP address in its shortest form, with no zone, and a port of 1 to 65535", s)
	}
	return at, nil
}

// parseInternal takes a destination of a workspace's Internal: one ParseHost takes that names its port
// and has no "*.".
func parseInternal(s string) (Destination, error) {
	d, err := ParseHost(s)
	switch {
	case err != nil:
		return Destination{}, err
	case d.wildcard:
		return Destination{}, fmt.Errorf("%q is led by \"*.\": an internal destination is one name or address", s)
	case !strings.Contains(s, ":"):
		return Destination{}, fmt.Errorf("%q names no port", s)
	}
	return d, nil
}

// MaxAddresses is the most addresses and prefixes that are set for one destination.
const MaxAddresses = 256

// parseAddresses returns the addresses and prefixes of ss, an address as the prefix of itself alone,
// and never nil. It refuses more than MaxAddresses, one that is neither or has a zone, and a prefix
// that is not in its masked form.
func parseAddresses(ss []string) ([]netip.Prefix, error) {
	if len(ss) > MaxAddresses {
		return nil, fmt.Errorf("more than %d addresses", MaxAddresses)
	}
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		p, err := netip.ParsePrefix(s)
		if a, aerr := netip.ParseAddr(s); aerr == nil && a.Zone() == "" {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("%q is neither an IP address with no zone nor a prefix in its masked form", s)
		}
		out[i] = p
	}
	return out, nil
}

// Matches reports whether a request for host and port goes to d: the port is d's, and host is a
// lowercase DNS name that is d's name or, for a wildcard, a name one or more labels below it. A
// caller lowercases the name it was sent, since DNS names are compared without case. An address is
// matched by itself alone, also mapped into IPv6.
func (d Destination) Matches(host string, port uint16) bool {
	if d.addr.IsValid() {
		a, err := netip.ParseAddr(host)
		return err == nil && a.Unmap() == d.addr && port == d.port
	}
	if port != d.port || !isName(host) {
		return false
	}
	if !d.wildcard {
		return host == d.name
	}
	below, ok := strings.CutSuffix(host, "."+d.name)
	return ok && below != ""
}

// Addr returns the address d is, and the zero Addr when d is a name.
func (d Destination) Addr() netip.Addr { return d.addr }

// Name returns d's name, without the "*." of a wildcard, and "" when d is an address.
func (d Destination) Name() string { return d.name }

// Wildcard reports whether d matches the names below its name rather than its name.
func (d Destination) Wildcard() bool { return d.wildcard }

// Port returns d's port.
func (d Destination) Port() uint16 { return d.port }

// String returns d as a workspace's Hosts hold it, its port always named.
func (d Destination) String() string {
	if d.addr.IsValid() {
		return netip.AddrPortFrom(d.addr, d.port).String()
	}
	s := d.name + ":" + strconv.FormatUint(uint64(d.port), 10)
	if d.wildcard {
		return "*." + s
	}
	return s
}

// below reports whether the name a is one or more labels below the name b.
func below(a, b string) bool {
	under, ok := strings.CutSuffix(a, "."+b)
	return ok && under != ""
}

// overlap returns what d and o both match, which is one of them since a destination is one address,
// one name or every name below one, and false when they match nothing in common.
func (d Destination) overlap(o Destination) (Destination, bool) {
	switch {
	case d.port != o.port || d.addr != o.addr:
		return Destination{}, false
	case d.wildcard == o.wildcard && d.name == o.name:
		return d, true
	case o.wildcard && below(d.name, o.name):
		return d, true
	case d.wildcard && below(o.name, d.name):
		return o, true
	}
	return Destination{}, false
}

// intersect returns what both a destination of as and one of bs match, each once.
func intersect(as, bs []Destination) []Destination {
	var out []Destination
	for _, a := range as {
		for _, b := range bs {
			if d, ok := a.overlap(b); ok && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// isName reports whether s is a lowercase DNS name of 253 characters at most.
func isName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}
