package gateway_test

import (
	"context"
	"crypto/x509"
	"net/netip"
	"slices"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

var (
	fakeRange = netip.MustParsePrefix("198.18.0.0/16")
	fakeAddr  = netip.MustParseAddr("198.18.7.7")
)

// newFaked returns an online gateway on a PC whose VPN's interface is in the fake-IP range and whose
// names resolve into it, with Config.FakeIP set to open.
func newFaked(t *testing.T, open netip.Prefix) *online {
	o := newOnline(t, true, func(c *gateway.Config) {
		c.FakeIP = open
		c.HostAddrs = func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("198.18.0.1/16")}, nil
		}
	})
	o.names[inside], o.names["web.example.org"] = []netip.Addr{fakeAddr}, []netip.Addr{fakeAddr}
	return o
}

func TestFakeIP_OpensTheNamedDestinationsAloneAndOnlyWhenSet(t *testing.T) {
	hosts := []string{inside, inside + ":8443", inside + ":80"}
	for name, tt := range map[string]struct {
		open    netip.Prefix
		reached bool
	}{
		"off":                             {netip.Prefix{}, false},
		"on":                              {fakeRange, true},
		"on for a range without the name": {netip.MustParsePrefix("198.19.0.0/16"), false},
	} {
		t.Run(name, func(t *testing.T) {
			o := newFaked(t, tt.open)
			require.NoError(t, o.gw.SetTable(onlineTable(hosts...)))
			for what, way := range o.ways() {
				assert.Equal(t, tt.reached, way(inside), "a name of the hosts: %s", what)
				before := len(o.dials())
				assert.False(t, way("web.example.org"), "a name the internet alone admits: %s", what)
				assert.Len(t, o.dials(), before, "nothing is dialed for it: %s", what)
			}
			for what, way := range o.byAddress(fakeAddr) {
				assert.False(t, way(), "the address: %s", what)
			}
			assert.Len(t, o.ask("udp", inside, dns.TypeA).Answer, map[bool]int{false: 0, true: 1}[tt.reached], "DNS, a name of the hosts")
			assert.Empty(t, o.ask("udp", "web.example.org", dns.TypeA).Answer, "DNS, a name the internet alone admits")
		})
	}
}

// The host's own address in the range stays closed, and so does what the range does not hold.
func TestFakeIP_OpensNeitherTheHostsOwnAddressNorAnotherRefusedOne(t *testing.T) {
	o := newFaked(t, fakeRange)
	o.names["own.example.net"] = []netip.Addr{netip.MustParseAddr("198.18.0.1")}
	o.names["private.example.net"] = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
	o.names["nat64.example.net"] = []netip.Addr{netip.MustParseAddr("64:ff9b::c612:707")}
	require.NoError(t, o.gw.SetTable(table("own.example.net", "private.example.net", "nat64.example.net")))
	for _, name := range []string{"own.example.net", "private.example.net", "nat64.example.net"} {
		assert.False(t, o.ways()["CONNECT to 443"](name), name)
	}
	assert.Empty(t, o.dials())
}

// The caller's ranges stay closed within the range: forbidden, and another workspace's addresses.
func TestFakeIP_KeepsTheWorkspacesPrefixesAndForbiddenClosed(t *testing.T) {
	o := newFaked(t, fakeRange)
	names := map[string]string{"workspace": "198.18.1.5", "forbidden": "198.18.2.5", "neighbour": "198.18.3.4"}
	var hosts []string
	for n, a := range names {
		o.names[n+".example.net"] = []netip.Addr{netip.MustParseAddr(a)}
		hosts = append(hosts, n+".example.net")
	}
	tb := table(hosts...)
	tb.WorkspacePrefixes = append(slices.Clone(tb.WorkspacePrefixes), netip.MustParsePrefix("198.18.1.0/24"))
	tb.Forbidden = append(slices.Clone(tb.Forbidden), netip.MustParsePrefix("198.18.2.0/24"))
	require.NoError(t, o.gw.SetTable(tb))
	for n := range names {
		assert.Equal(t, n == "neighbour", o.ways()["CONNECT to 443"](n+".example.net"), n)
	}
}

// A table that stops naming the host ends what it reached through the range, though the workspace is
// still on the internet.
func TestFakeIP_EndsAConnectionOnceTheTableNoLongerNamesItsHost(t *testing.T) {
	for name, tt := range map[string]struct {
		hosts  string
		goesOn bool
	}{"still named": {inside, true}, "no longer named": {"other.example.net", false}} {
		t.Run(name, func(t *testing.T) {
			o := newFaked(t, fakeRange)
			o.target = o.upstream.Addr().String() // the echo, so that a tunnel is seen to carry
			require.NoError(t, o.gw.SetTable(onlineTable(inside)))
			carries := o.tunnelled(inside + ":443")
			require.NoError(t, o.gw.SetTable(onlineTable(tt.hosts)))
			assert.Equal(t, tt.goesOn, carries())
		})
	}
}

func TestFakeIP_OpensATokenProvidersAndAModelAPIsHost(t *testing.T) {
	for name, open := range map[string]netip.Prefix{"off": {}, "on": fakeRange} {
		t.Run(name, func(t *testing.T) {
			o := newFaked(t, open)
			require.NoError(t, o.gw.SetTable(table()))
			for _, c := range []string{"token", "model"} {
				client := gateway.TokenClient(o.dialer, x509.NewCertPool())
				if c == "model" {
					client = gateway.LLMClient(o.dialer, x509.NewCertPool())
				}
				before := len(o.dials())
				_, err := client.Get("https://" + inside + "/v1")
				require.Error(t, err, "the server speaks no TLS")
				assert.Equal(t, open.IsValid(), len(o.dials()) > before, "%s: by a name", c)
				before = len(o.dials())
				_, err = client.Get("https://" + fakeAddr.String() + "/v1")
				require.Error(t, err)
				assert.Len(t, o.dials(), before, "%s: by the address", c)
			}
		})
	}
}

// DefaultDial refuses the range; a gateway's own default admits what Config.FakeIP opens. The dial's
// context has ended, so nothing is sent.
func TestNew_DialsTheFakeIPRangeItIsSetToOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	to := netip.AddrPortFrom(fakeAddr, 443)
	_, err := gateway.DefaultDial(ctx, to)
	assert.ErrorContains(t, err, "benchmarking")

	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Dial, c.FakeIP = nil, fakeRange })
	_, err = f.gw.Dial(ctx, to)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "benchmarking")
}
