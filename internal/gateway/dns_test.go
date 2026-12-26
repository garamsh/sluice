package gateway_test

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/metrics"
)

const dnsPort uint16 = 5353

// dnsFixture is a transparent fixture with a DNS listener, and the UDP socket it opened.
type dnsFixture struct {
	*transparent
	udpMu sync.Mutex
	udp   net.PacketConn
}

func newDNS(t *testing.T, with ...func(*gateway.Config)) *dnsFixture {
	d := &dnsFixture{}
	d.transparent = newTransparent(t, append([]func(*gateway.Config){func(c *gateway.Config) {
		c.DNSPort = dnsPort
		c.ListenDNSUDP = func(addr netip.Addr, port uint16) (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			d.udpMu.Lock()
			d.udp = pc
			d.udpMu.Unlock()
			return pc, err
		}
	}}, with...)...)
	return d
}

func (d *dnsFixture) udpAddr() string {
	d.udpMu.Lock()
	defer d.udpMu.Unlock()
	require.NotNil(d.t, d.udp)
	return d.udp.LocalAddr().String()
}

// ask sends one query for name of qtype over network and returns the answer.
func (d *dnsFixture) ask(network, name string, qtype uint16) *dns.Msg {
	to := d.udpAddr()
	if network == "tcp" {
		to = d.addr(dnsPort)
	}
	m := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
	r, _, err := (&dns.Client{Net: network}).Exchange(m, to)
	require.NoError(d.t, err)
	return r
}

func TestGateway_AnswersDNSForTheNamesAWorkspaceMayReachOverUDPAndTCP(t *testing.T) {
	d := newDNS(t)
	d.names["api.example.net"] = []netip.Addr{publicAddr, netip.MustParseAddr("2606:4700::1")}
	d.names["x.example.org"] = []netip.Addr{publicAddr2}
	require.NoError(t, d.gw.SetTable(table("api.example.net:443", "*.example.org:8080")))

	for _, network := range []string{"udp", "tcp"} {
		r := d.ask(network, "api.example.net", dns.TypeA)
		require.Equal(t, dns.RcodeSuccess, r.Rcode, network)
		require.Len(t, r.Answer, 1, network)
		assert.Equal(t, publicAddr.String(), r.Answer[0].(*dns.A).A.String())

		r = d.ask(network, "API.example.net", dns.TypeAAAA)
		require.Len(t, r.Answer, 1, network+": the name is compared without case")
		assert.Equal(t, "2606:4700::1", r.Answer[0].(*dns.AAAA).AAAA.String())

		r = d.ask(network, "x.example.org", dns.TypeA)
		require.Len(t, r.Answer, 1, network+": a wildcard host's names, on whatever port")
	}
	r := d.ask("udp", "api.example.net", dns.TypeTXT)
	assert.Equal(t, dns.RcodeSuccess, r.Rcode)
	assert.Empty(t, r.Answer, "another type of a permitted name has no data")
}

func TestGateway_RefusesDNSForANameAWorkspaceMayNotReach(t *testing.T) {
	d := newDNS(t)
	d.names["evil.example.com"] = []netip.Addr{publicAddr}
	d.names["example.org"] = []netip.Addr{publicAddr}
	require.NoError(t, d.gw.SetTable(table("api.example.net", "*.example.org")))

	for _, network := range []string{"udp", "tcp"} {
		for _, name := range []string{"evil.example.com", "example.org", "api.example.net.evil.example.com"} {
			r := d.ask(network, name, dns.TypeA)
			assert.Equal(t, dns.RcodeRefused, r.Rcode, "%s %s", network, name)
			assert.Empty(t, r.Answer)
		}
	}
	d.fixture.mu.Lock()
	defer d.fixture.mu.Unlock()
	assert.Empty(t, d.resolves, "a refused name is never resolved")
}

func TestGateway_DropsTheAddressesDNSMayNotLeadTo(t *testing.T) {
	d := newDNS(t)
	d.names["mixed.example.net"] = []netip.Addr{netip.MustParseAddr("127.0.0.1"), machineAddr, publicAddr}
	d.names["inside.example.net"] = []netip.Addr{netip.MustParseAddr("127.0.0.1"), machineAddr, hostAddr}
	d.names["v6.example.net"] = []netip.Addr{publicAddr}
	require.NoError(t, d.gw.SetTable(table("mixed.example.net", "inside.example.net", "v6.example.net")))

	r := d.ask("udp", "mixed.example.net", dns.TypeA)
	require.Len(t, r.Answer, 1, "loopback and a machine's address are dropped, the public one stays")
	assert.Equal(t, publicAddr.String(), r.Answer[0].(*dns.A).A.String())

	r = d.ask("tcp", "inside.example.net", dns.TypeA)
	assert.Equal(t, dns.RcodeRefused, r.Rcode, "a name that leads only to loopback, a machine's and the host's own addresses is refused")
	assert.Empty(t, r.Answer)

	r = d.ask("tcp", "v6.example.net", dns.TypeAAAA)
	assert.Equal(t, dns.RcodeSuccess, r.Rcode, "no address of the family asked for is no data, not a refusal")
	assert.Empty(t, r.Answer)
}

func TestGateway_RefusesDNSFromASourceNoWorkspaceHasAndOpensNoneUnlessConfigured(t *testing.T) {
	d := newDNS(t)
	d.names["api.example.net"] = []netip.Addr{publicAddr}
	tb := table("api.example.net")
	tb.Workspaces[0].Source = netip.MustParseAddr("10.88.0.9")
	require.NoError(t, d.gw.SetTable(tb))
	r := d.ask("udp", "api.example.net", dns.TypeA)
	assert.Equal(t, dns.RcodeRefused, r.Rcode)

	tr := newTransparent(t)
	require.NoError(t, tr.gw.SetTable(table("api.example.net")))
	tr.mu.Lock()
	defer tr.mu.Unlock()
	assert.NotContains(t, tr.opened, dnsPort, "a gateway configured with no DNS port opens none")
}

func TestGateway_CountsDNSQueriesByTheListener(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("sluice")
	d := newDNS(t, func(c *gateway.Config) { c.Metrics = metrics.New(meter) })
	d.names["api.example.net"] = []netip.Addr{publicAddr}
	require.NoError(t, d.gw.SetTable(table("api.example.net")))
	d.ask("udp", "api.example.net", dns.TypeA)
	d.ask("tcp", "evil.example.com", dns.TypeA)

	assert.Equal(t, map[string]int64{
		"outcome=answered,via=dns,workspace=" + workspaceID: 1,
		"outcome=refused,via=dns,workspace=" + workspaceID:  1,
	}, counts(t, reader)["sluice.connections"])
}
