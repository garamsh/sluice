package core_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/sluice/internal/core"
)

// networks are those of the tests: addresses of the host's own and the public networks two of them
// are in, the workspaces' prefix, and a private and a public range of the caller's.
var networks = core.Networks{
	Own:        []netip.Addr{netip.MustParseAddr("93.184.215.7"), netip.MustParseAddr("10.20.0.7"), netip.MustParseAddr("2606:4700::7")},
	Neighbours: []netip.Prefix{netip.MustParsePrefix("93.184.215.0/29"), netip.MustParsePrefix("2606:4700::/64")},
	Workspaces: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16")},
	Forbidden:  []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("34.118.224.0/20"), netip.MustParsePrefix("2a00:1450::/32")},
}

func TestCheckAddress(t *testing.T) {
	const (
		public   = "public"   // admitted for every reach
		internal = "internal" // admitted for ReachInternal alone
		closed   = "closed"   // admitted for none
	)
	tests := []struct {
		name, addr, want string
	}{
		{"public", "93.184.215.14", public},
		{"public, beside 172.16/12", "172.32.0.1", public},
		{"public, beside 100.64/10", "100.128.0.1", public},
		{"public, beside 198.18/15", "198.20.0.1", public},
		{"public IPv6", "2606:4700:4700::1111", public},
		{"public, beside the host's network", "93.184.215.8", public},
		{"public IPv6, beside the host's network", "2606:4700:0:1::7", public},
		{"mapped public", "::ffff:93.184.215.14", public},
		{"NAT64 of a public address", "64:ff9b::5db8:d70e", public},

		{"private", "10.1.2.3", internal},
		{"private, 172.16/12", "172.31.255.254", internal},
		{"private, 192.168/16", "192.168.1.1", internal},
		{"shared address space", "100.64.0.1", internal},
		{"unique local", "fd12::1", internal},
		{"the caller's private range", "10.96.0.10", internal},
		{"the caller's public range", "34.118.230.1", internal},
		{"the caller's public IPv6 range", "2a00:1450::1", internal},
		{"mapped private", "::ffff:10.1.2.3", internal},
		{"on the host's network", "93.184.215.6", internal},
		{"on the host's network over IPv6", "2606:4700::6", internal},
		{"NAT64 of the host's network", "64:ff9b::5db8:d706", internal},
		{"NAT64 of a private address", "64:ff9b::a01:203", internal},
		{"NAT64 of the caller's public range", "64:ff9b::2276:e601", internal},

		{"this network", "0.1.2.3", closed},
		{"unspecified", "0.0.0.0", closed},
		{"IPv6 unspecified", "::", closed},
		{"loopback", "127.1.2.3", closed},
		{"IPv6 loopback", "::1", closed},
		{"mapped loopback", "::ffff:127.0.0.1", closed},
		{"IPv4-compatible loopback", "::7f00:1", closed},
		{"NAT64 of loopback", "64:ff9b::7f00:1", closed},
		{"link-local, a metadata service", "169.254.169.254", closed},
		{"local-use NAT64 of a public address", "64:ff9b:1:abcd::5db8:d70e", closed},
		{"local-use NAT64 of a private address, as a /48", "64:ff9b:1:a00:0:100:808:808", closed},
		{"beside NAT64's prefixes", "64:ff9b:2::1", closed},
		{"IPv4-compatible private", "::a01:203", closed},
		{"IPv4-compatible public", "::5db8:d70e", closed},
		{"IPv4-translated", "::ffff:0:10.0.0.1", closed},
		{"below global unicast", "1::1", closed},
		{"above global unicast", "4000::1", closed},
		{"beside unique local", "fe00::1", closed},
		{"IPv6 link-local", "fe80::1", closed},
		{"IPv6 link-local with a zone", "fe80::1%eth0", closed},
		{"AWS's metadata over IPv6", "fd00:ec2::254", closed},
		{"Google Cloud's metadata over IPv6", "fd20:ce::254", closed},
		{"AWS's resolver over IPv6", "fd00:ec2::253", closed},
		{"Oracle Cloud's metadata over IPv6", "fd00:c1::a9fe:a9fe", closed},
		{"Scaleway's metadata over IPv6", "fd00:42::42", closed},
		{"Akamai's metadata over IPv6", "fd00:a9fe:a9fe::1", closed},
		{"beside a metadata service", "fd00:42::43", internal},
		{"Azure's platform service", "168.63.129.16", closed},
		{"beside Azure's platform service", "168.63.129.17", public},
		{"Alibaba Cloud's metadata", "100.100.100.200", closed},
		{"IETF protocol assignments", "192.0.0.8", closed},
		{"documentation", "192.0.2.1", closed},
		{"documentation, 198.51.100/24", "198.51.100.1", closed},
		{"documentation, 203.0.113/24", "203.0.113.1", closed},
		{"the 6to4 relay anycast", "192.88.99.1", closed},
		{"benchmarking", "198.19.0.1", closed},
		{"multicast", "239.1.1.1", closed},
		{"reserved", "240.0.0.1", closed},
		{"broadcast", "255.255.255.255", closed},
		{"discard-only", "100::1", closed},
		{"Teredo", "2001:0:4136:e378:8000:63bf:a247:28f1", closed},
		{"IPv6 benchmarking", "2001:2::1", closed},
		{"ORCHID", "2001:10::1", closed},
		{"ORCHIDv2", "2001:20::1", closed},
		{"IPv6 documentation", "2001:db8::1", closed},
		{"IPv6 documentation, 3fff::/20", "3fff:fff::1", closed},
		{"the dummy prefix", "100:0:0:1::1", closed},
		{"segment routing", "5f00::1", closed},
		{"IETF protocol assignments over IPv6", "2001:1ff::1", closed},
		{"6to4 of a public address", "2002:5db8:d70e::1", closed},
		{"site-local", "fec0::1", closed},
		{"IPv6 multicast", "ff05::2", closed},
		{"the host's own", "93.184.215.7", closed},
		{"the host's own private address", "10.20.0.7", closed},
		{"the host's own over IPv6", "2606:4700::7", closed},
		{"the host's own, mapped", "::ffff:93.184.215.7", closed},
		{"NAT64 of the host's own", "64:ff9b::5db8:d707", closed},
		{"a workspace's", "10.88.0.5", closed},
		{"a workspace's, mapped", "::ffff:10.88.0.5", closed},
		{"NAT64 of a workspace's", "64:ff9b::a58:5", closed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := netip.MustParseAddr(tt.addr)
			err := core.CheckAddress(a, networks, core.ReachPublic)
			assert.Equal(t, tt.want == public, err == nil, "ReachPublic: %v", err)
			err = core.CheckAddress(a, networks, core.ReachInternal)
			assert.Equal(t, tt.want != closed, err == nil, "ReachInternal: %v", err)
		})
	}
	assert.Error(t, core.CheckAddress(netip.Addr{}, core.Networks{}, core.ReachInternal))
}

// The blocks of IANA's special-purpose registries whose Globally Reachable is False or empty, or N/A
// for 6to4 and Teredo, as the registries stood on 2026-12-26, but for the IPv4-mapped and NAT64 ones,
// which are checked as the IPv4 address they carry.
func TestCheckAddress_RefusesEachBlockIANACallsNotGloballyReachableAtBothItsEnds(t *testing.T) {
	for _, block := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::1/128", "::/128", "100::/64", "100:0:0:1::/64", "2001::/23", "2001::/32", "2001:2::/48", "2001:10::/28", "2001:db8::/32",
		"2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10",
	} {
		p := netip.MustParsePrefix(block)
		last := p.Addr().AsSlice()
		for i := p.Bits(); i < len(last)*8; i++ {
			last[i/8] |= 0x80 >> (i % 8)
		}
		end, _ := netip.AddrFromSlice(last)
		for _, a := range []netip.Addr{p.Addr(), end} {
			assert.Error(t, core.CheckAddress(a, core.Networks{}, core.ReachPublic), "%v of %s", a, block)
		}
	}
	for _, beside := range []string{"2000::", "2001:200::", "2001:db7:ffff::1", "3ffe:ffff::1", "3fff:1000::", "3fff:ffff::1"} {
		assert.NoError(t, core.CheckAddress(netip.MustParseAddr(beside), core.Networks{}, core.ReachPublic), "control: %s, beside a block", beside)
	}
}

// Whatever netip calls not global unicast, or private, is refused for a public destination: each /16
// of IPv4 at both its ends.
func TestCheckAddress_RefusesWhatIsNotGlobalUnicastOrIsPrivate(t *testing.T) {
	checked := 0
	for hi := range 256 {
		for lo := range 256 {
			for _, end := range []byte{0, 255} {
				a := netip.AddrFrom4([4]byte{byte(hi), byte(lo), end, end})
				if a.IsGlobalUnicast() && !a.IsPrivate() {
					continue
				}
				checked++
				assert.Error(t, core.CheckAddress(a, core.Networks{}, core.ReachPublic), a.String())
			}
		}
	}
	assert.Greater(t, checked, 1000, "the sweep reached the predicates' ranges")
}

// A network is refused as the interface states it, but one wider than any that exists: it would close
// every public address.
func TestNeighbours(t *testing.T) {
	for in, want := range map[string]string{
		"93.184.215.7/24": "93.184.215.0/24", "93.184.215.7/32": "93.184.215.7/32", "10.1.2.3/8": "10.0.0.0/8",
		"2a01:4f8:1:2::5/64": "2a01:4f8:1:2::/64", "2a01:4f8::5/16": "2a01::/16",
	} {
		got, ok := core.Neighbours(netip.MustParsePrefix(in))
		assert.True(t, ok, in)
		assert.Equal(t, netip.MustParsePrefix(want), got)
	}
	for _, wide := range []string{"93.184.215.7/0", "93.184.215.7/7", "2a01:4f8:1:2::5/0", "2a01:4f8:1:2::5/3", "2a01:4f8:1:2::5/15"} {
		_, ok := core.Neighbours(netip.MustParsePrefix(wide))
		assert.False(t, ok, wide)
	}
}

func TestWorkspace_ReachesInsideOnlyWhereItsInternalAndItsHostsNameTheSameDestination(t *testing.T) {
	d := core.NewDestination
	w := core.Workspace{
		Destinations: []core.Destination{d("tools.example", false, 443), d("example.org", true, 443), d("listed.example", false, 443)},
		Internal:     []core.Destination{d("tools.example", false, 443), d("a.example.org", false, 443), d("unnamed.example", false, 443), d("listed.example", false, 8443)},
	}
	assert.Equal(t, core.ReachInternal, w.Reach("tools.example", 443))
	assert.Equal(t, []uint16{443}, w.InternalPorts("tools.example"))
	for name, port := range map[string]uint16{
		"a.example.org":   443, // named by a wildcard alone
		"unnamed.example": 443,
		"listed.example":  443, // on another port
	} {
		assert.Equal(t, core.ReachPublic, w.Reach(name, port), name)
		assert.Empty(t, w.InternalPorts(name), name)
	}
	assert.Equal(t, core.ReachPublic, w.Reach("tools.example", 80))
}

// A host service is the one address of the host's own that an internal destination may be at.
func TestCheckAddress_AdmitsTheHostsOwnAddressOnlyAsTheServiceOfAnInternalDestination(t *testing.T) {
	own := netip.MustParseAddr("93.184.215.7")
	n := networks
	n.Service = own
	assert.NoError(t, core.CheckAddress(own, n, core.ReachInternal))
	assert.NoError(t, core.CheckAddress(netip.MustParseAddr("::ffff:93.184.215.7"), n, core.ReachInternal))
	assert.Error(t, core.CheckAddress(own, n, core.ReachPublic))
	assert.Error(t, core.CheckAddress(netip.MustParseAddr("10.20.0.7"), n, core.ReachInternal), "another of the host's own")
	assert.Error(t, core.CheckAddress(own, networks, core.ReachInternal), "no service")
	for _, a := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1", "168.63.129.16"} {
		n := networks
		n.Service = netip.MustParseAddr(a)
		n.Own = []netip.Addr{n.Service}
		assert.Error(t, core.CheckAddress(n.Service, n, core.ReachInternal), a)
	}
	n = networks
	n.Service = netip.MustParseAddr("10.88.0.5")
	assert.Error(t, core.CheckAddress(n.Service, n, core.ReachInternal), "a workspace's address")
}

func TestCheckHostService_RefusesAnAddressNoDestinationMayBeAtAndTheListenAddress(t *testing.T) {
	listen := netip.MustParseAddr("10.88.0.1")
	for a, ok := range map[string]bool{
		"93.184.215.7": true, "10.20.0.7": true, "fd12::7": true,
		"127.0.0.1": false, "::1": false, "0.0.0.0": false, "169.254.169.254": false, "fe80::1": false, "224.0.0.1": false,
		"168.63.129.16": false, "192.0.2.1": false, "198.18.0.1": false, "10.88.0.1": false, "::ffff:10.88.0.1": false,
	} {
		assert.Equal(t, ok, core.CheckHostService(netip.MustParseAddr(a), listen) == nil, a)
	}
}

func TestRules_HostServiceIsTheAddressItselfThatHostsAndInternalBothName(t *testing.T) {
	at := netip.MustParseAddrPort("93.184.215.7:7443")
	dest := core.NewAddressDestination(at.Addr(), at.Port())
	named := core.NewDestination("node.example.com", false, at.Port())
	listen := netip.MustParseAddr("10.88.0.1")
	rules := core.NewRules(listen, nil, nil).WithHostServices([]netip.AddrPort{at, netip.AddrPortFrom(listen, 7443)})
	both := core.Workspace{Destinations: []core.Destination{dest, named}, Internal: []core.Destination{dest, named}}

	assert.Equal(t, at.Addr(), rules.HostService(both, at.Addr().String(), at.Port()))
	for name, got := range map[string]netip.Addr{
		"a name":                rules.HostService(both, "node.example.com", at.Port()),
		"another port":          rules.HostService(both, at.Addr().String(), at.Port()+1),
		"hosts alone":           rules.HostService(core.Workspace{Destinations: []core.Destination{dest}}, at.Addr().String(), at.Port()),
		"on the internet alone": rules.HostService(core.Workspace{Internet: true}, at.Addr().String(), at.Port()),
		"the listen address":    rules.HostService(core.Workspace{Destinations: []core.Destination{core.NewAddressDestination(listen, 7443)}, Internal: []core.Destination{core.NewAddressDestination(listen, 7443)}}, listen.String(), 7443),
		"rules that list none":  core.NewRules(listen, nil, nil).HostService(both, at.Addr().String(), at.Port()),
	} {
		assert.False(t, got.IsValid(), name)
	}
}
