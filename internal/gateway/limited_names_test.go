package gateway_test

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/metrics"
)

const (
	siteName = "www.example.com"
	// otherName is a name that is not the limited one and may lead to the same address.
	otherName = "web.example.org"
)

var publicAddr6 = netip.MustParseAddr("2606:2800:21f::10")

// limitedFixture is an online gateway with one limited name, whose lookups answer what the test sets.
type limitedFixture struct {
	*online
	tick chan time.Time

	siteMu sync.Mutex
	at     map[string][]netip.Addr
	fails  map[string]error
	known  []bool
	waits  []time.Duration
}

// LimitedName records what the gateway says of the name's addresses.
func (l *limitedFixture) LimitedName(_ string, known bool) {
	l.siteMu.Lock()
	defer l.siteMu.Unlock()
	l.known = append(l.known, known)
}

// limitedMetrics counts nothing but the limited names.
type limitedMetrics struct {
	core.Metrics
	l *limitedFixture
}

func (m limitedMetrics) LimitedName(name string, known bool) { m.l.LimitedName(name, known) }

// newLimited returns a gateway that opens siteName, which leads to at, on ports alone.
func newLimited(t *testing.T, at []netip.Addr, ports ...uint16) *limitedFixture {
	n, err := core.NewLimitedName(siteName, ports...)
	require.NoError(t, err)
	l := &limitedFixture{tick: make(chan time.Time), fails: map[string]error{}}
	l.leadsTo(at...)
	l.online = newOnline(t, true, func(c *gateway.Config) {
		c.LimitedNames = []core.LimitedName{n}
		c.LimitedWait = func(d time.Duration) <-chan time.Time {
			l.siteMu.Lock()
			defer l.siteMu.Unlock()
			l.waits = append(l.waits, d)
			return l.tick
		}
		c.Metrics = limitedMetrics{metrics.New(nil), l}
		c.LookupLimited = func(_ context.Context, network, name string) ([]netip.Addr, error) {
			l.siteMu.Lock()
			defer l.siteMu.Unlock()
			assert.Equal(t, siteName, name)
			if err := l.fails[network]; err != nil {
				return nil, err
			}
			if len(l.at[network]) == 0 {
				return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			}
			return l.at[network], nil
		}
	})
	l.look()
	return l
}

// leadsTo sets where the name leads from the next lookup on.
func (l *limitedFixture) leadsTo(at ...netip.Addr) {
	l.siteMu.Lock()
	defer l.siteMu.Unlock()
	l.at = map[string][]netip.Addr{}
	for _, a := range at {
		network := "ip4"
		if a.Is6() {
			network = "ip6"
		}
		l.at[network] = append(l.at[network], a)
	}
}

// fail sets the error the lookups of each network end with from the next one on, nil for none.
func (l *limitedFixture) fail(err error, networks ...string) {
	l.siteMu.Lock()
	defer l.siteMu.Unlock()
	for _, n := range networks {
		l.fails[n] = err
	}
}

// look has the gateway look the name up. A tick is taken once the lookup before it is done, so the
// second is taken after the first's.
func (l *limitedFixture) look() {
	l.tick <- time.Time{}
	l.tick <- time.Time{}
}

// says is the last thing the metrics were told of the name.
func (l *limitedFixture) says() bool {
	l.siteMu.Lock()
	defer l.siteMu.Unlock()
	return l.known[len(l.known)-1]
}

// waiting is how long the gateway waits before its next lookup.
func (l *limitedFixture) waiting() time.Duration {
	l.siteMu.Lock()
	defer l.siteMu.Unlock()
	return l.waits[len(l.waits)-1]
}

// portOf is the port each of ways and byAddress leaves on.
var portOf = map[string]uint16{
	"CONNECT to 443": 443, "CONNECT to another port": 8443, "an http:// URL": 80, "transparent HTTP": 80, "transparent TLS": 443,
	"an http:// URL of the address": 8080, "transparent HTTP whose Host is the address": 80, "transparent HTTP with no Host": 80,
	"transparent TLS with no server name": 443, "transparent TCP": 5432,
}

// everyWay are ways to otherName, which leads to a, and byAddress to a.
func (l *limitedFixture) everyWay(a netip.Addr) map[string]func() bool {
	l.resolvesTo(otherName, a)
	out := map[string]func() bool{}
	for what, way := range l.ways() {
		out["by a name: "+what] = func() bool { return way(otherName) }
	}
	for what, way := range l.byAddress(a) {
		if what == "an http:// URL" {
			what = "an http:// URL of the address"
		}
		out["by the address: "+what] = way
	}
	return out
}

func wayPort(t *testing.T, what string) uint16 {
	_, way, _ := strings.Cut(what, ": ")
	require.Contains(t, portOf, way)
	return portOf[way]
}

func TestLimitedName_OpensItsAddressOnItsPortsAloneByEveryWay(t *testing.T) {
	hosts := []string{otherName, otherName + ":8443", otherName + ":80"}
	for name, tt := range map[string]struct {
		site, reached string
	}{
		"IPv4": {"93.184.215.10", "93.184.215.10"}, "IPv6": {publicAddr6.String(), publicAddr6.String()},
		"IPv4 mapped into IPv6": {"93.184.215.10", "::ffff:93.184.215.10"}, "IPv4 through NAT64": {"93.184.215.10", "64:ff9b::5db8:d70a"},
	} {
		for _, ports := range [][]uint16{{443}, {80, 8443}} {
			t.Run(name, func(t *testing.T) {
				l := newLimited(t, []netip.Addr{netip.MustParseAddr(tt.site)}, ports...)
				for _, hosts := range [][]string{nil, hosts} {
					require.NoError(t, l.gw.SetTable(onlineTable(hosts...)))
					for what, way := range l.everyWay(netip.MustParseAddr(tt.reached)) {
						assert.Equal(t, slices.Contains(ports, wayPort(t, what)), way(), "hosts %v, %s", hosts, what)
					}
				}
				for _, d := range l.dials() {
					assert.Contains(t, ports, d.Port(), "nothing else is dialed")
				}
				for what, way := range l.everyWay(publicAddr2) {
					assert.True(t, way(), "control, another address: %s", what)
				}
			})
		}
	}
}

func TestLimitedName_IsGoneAroundByTheNamesOtherAddress(t *testing.T) {
	l := newLimited(t, []netip.Addr{publicAddr}, 443)
	l.names[otherName] = []netip.Addr{publicAddr, publicAddr2}
	require.NoError(t, l.gw.SetTable(onlineTable()))
	assert.True(t, l.ways()["CONNECT to another port"](otherName))
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr2, 8443)}, l.dials())
}

// What the caller lists as internal and a model API stay as they are; a token provider is reached as
// a workspace's destination is.
func TestLimitedName_LeavesAnInternalDestinationAndAModelAPIAsTheyAre(t *testing.T) {
	l := newLimited(t, []netip.Addr{publicAddr}, 443)
	l.names[inside] = []netip.Addr{publicAddr}
	require.NoError(t, l.gw.SetTable(table(inside+":8443")))
	way := l.ways()["CONNECT to another port"]
	assert.False(t, way(inside), "control: not internal")
	require.NoError(t, l.gw.SetTable(internalTable([]string{inside + ":8443"}, inside+":8443")))
	assert.True(t, way(inside))
	for what, tt := range map[string]struct {
		client *http.Client
		dialed int
	}{
		"a model API":      {gateway.LLMClient(l.dialer, x509.NewCertPool()), 1},
		"a token provider": {gateway.TokenClient(l.dialer, x509.NewCertPool()), 0},
	} {
		before := len(l.dials())
		_, err := tt.client.Get("https://" + inside + ":8443/v1")
		require.Error(t, err, "the server speaks no TLS")
		assert.Len(t, l.dials(), before+tt.dialed, what)
	}
}

func TestLimitedName_RefusesWhatNoHostsNameWhileItsAddressesAreNotKnown(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	broken := errors.New("server misbehaving")
	l := newLimited(t, nil, 443)
	at := func(since time.Duration) { l.setNow(start.Add(since)); l.look() }
	reached := func(want bool, when string) {
		t.Helper()
		assert.Equal(t, want, l.says(), "the metric, %s", when)
		assert.Equal(t, map[bool]time.Duration{true: 30 * time.Second, false: 5 * time.Second}[want], l.waiting(), "the next lookup, %s", when)
		for what, way := range l.everyWay(publicAddr2) {
			assert.Equal(t, want, way(), "%s: %s", when, what)
		}
		for what, way := range l.ways() {
			if port := portOf[what]; port != 8443 {
				assert.True(t, way("listed.example.net"), "a name of the hosts, %s: %s", when, what)
			}
		}
	}
	l.names["listed.example.net"] = []netip.Addr{publicAddr2}
	require.NoError(t, l.gw.SetTable(onlineTable("listed.example.net", "listed.example.net:80")))

	at(0)
	reached(false, "the name has no address")
	assert.Equal(t, "ERROR", l.waitLine("egress limited name")["level"])
	l.leadsTo(publicAddr)
	l.fail(broken, "ip6")
	at(time.Minute)
	reached(false, "IPv6 was never answered")
	l.fail(nil, "ip6")
	at(2 * time.Minute)
	reached(true, "the name is found")
	l.fail(broken, "ip4", "ip6")
	at(12 * time.Minute)
	reached(true, "for ten minutes")
	at(12*time.Minute + time.Second)
	reached(false, "past ten minutes")
	l.names["listed.example.net"] = []netip.Addr{publicAddr}
	assert.False(t, l.ways()["an http:// URL"]("listed.example.net"), "the addresses found last still count")
	l.names["listed.example.net"] = []netip.Addr{publicAddr2}
	l.fail(nil, "ip4", "ip6")
	at(13 * time.Minute)
	reached(true, "the name is found again")

	var outcomes []string
	for _, line := range l.log.lines(t) {
		if line["msg"] == "egress limited name" {
			outcomes = append(outcomes, line["outcome"].(string))
		}
	}
	assert.Equal(t, []string{"unknown", "unknown", "found", "failed", "unknown", "found"}, outcomes, "one line for each change")
}

// A hosts file that lists a name with an IPv4 address alone has the resolver answer for IPv6 with a
// *net.AddrError, as an AAAA record that is an IPv4 address does.
func TestLimitedName_IsFoundWithAnAddressOfOneFamilyAlone(t *testing.T) {
	for name, tt := range map[string]struct {
		at    netip.Addr
		other string
	}{"IPv4": {publicAddr, "ip6"}, "IPv6": {publicAddr6, "ip4"}} {
		for what, err := range map[string]error{
			"a hosts file": &net.AddrError{Err: "no suitable address found", Addr: siteName},
			"DNS":          &net.DNSError{Err: "no such host", Name: siteName, IsNotFound: true},
		} {
			t.Run(name+" in "+what, func(t *testing.T) {
				l := newLimited(t, nil, 443)
				require.NoError(t, l.gw.SetTable(onlineTable()))
				require.False(t, l.says(), "control: not found before")
				l.leadsTo(tt.at)
				l.fail(err, tt.other)
				l.look()
				assert.True(t, l.says())
				assert.True(t, l.byAddress(publicAddr2)["transparent TCP"](), "the internet is open")
				assert.False(t, l.byAddress(tt.at)["transparent TCP"](), "and the address closed")
			})
		}
	}
}

func TestLimitedName_FollowsItsAddressAndKeepsTheOneBeforeForAnHour(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	l := newLimited(t, []netip.Addr{publicAddr}, 443)
	require.NoError(t, l.gw.SetTable(onlineTable()))
	open := func(a netip.Addr) bool { return l.byAddress(a)["transparent TCP"]() }
	assert.Equal(t, []bool{false, true}, []bool{open(publicAddr), open(publicAddr2)})
	l.leadsTo(publicAddr2, publicAddr6)
	l.setNow(start)
	l.look()
	assert.Equal(t, []bool{false, false, false}, []bool{open(publicAddr), open(publicAddr2), open(publicAddr6)})
	l.setNow(start.Add(time.Hour))
	l.look()
	assert.Equal(t, []bool{true, false, false}, []bool{open(publicAddr), open(publicAddr2), open(publicAddr6)})
}

func TestLimitedName_EndsAnOpenConnectionItsNewAddressCloses(t *testing.T) {
	const listed = "listed.example.net"
	for name, tt := range map[string]struct {
		target string
		moves  bool
		goesOn bool
	}{
		"to its new address, on another port":              {publicAddr2.String() + ":8443", true, false},
		"by a name of the hosts, on another port":          {listed + ":8443", true, false},
		"to its new address, on its port":                  {publicAddr2.String() + ":443", true, true},
		"to an address it does not lead to":                {"93.184.215.12:8443", true, true},
		"control: to the address, which it never leads to": {publicAddr2.String() + ":8443", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLimited(t, []netip.Addr{publicAddr}, 443)
			l.target = l.upstream.Addr().String() // the echo, so that a tunnel is seen to carry
			l.names[listed] = []netip.Addr{publicAddr2}
			require.NoError(t, l.gw.SetTable(onlineTable(listed+":8443")))
			carries := l.tunnelled(tt.target)
			l.look()
			if tt.moves {
				l.leadsTo(publicAddr2)
				l.look()
			}
			assert.Equal(t, tt.goesOn, carries())
			if !tt.goesOn {
				assert.Contains(t, l.waitLine("egress ended")["reason"], "a limited name's address")
			}
		})
	}
}

// The name comes to lead to an address while the gateway connects there, so no connection was there to
// end.
func TestLimitedName_RefusesAConnectionItClosedWhileItWasMade(t *testing.T) {
	l := newLimited(t, []netip.Addr{publicAddr}, 443)
	require.NoError(t, l.gw.SetTable(onlineTable()))
	dialing, looked := make(chan struct{}), make(chan struct{})
	l.gw.BeforeDial(func() { close(dialing); <-looked })
	go func() {
		<-dialing
		l.leadsTo(publicAddr2)
		l.look()
		close(looked)
	}()
	resp, _, _ := l.send(connectTo(publicAddr2.String() + ":8443"))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Len(t, l.dials(), 1, "control: the destination answered")
}

// The workspace is told of a limited name what it is told of any other address it may not reach; the
// log says why.
func TestLimitedName_AnswersAsOtherRefusalsDoAndLogsWhy(t *testing.T) {
	const missing, listed, listedInside = "absent.example.net", "listed.example.net", "listed-inside.example.net"
	l := newLimited(t, []netip.Addr{publicAddr}, 443)
	l.names[otherName], l.names[listed] = []netip.Addr{publicAddr}, []netip.Addr{publicAddr}
	l.names[listedInside] = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
	require.NoError(t, l.gw.SetTable(onlineTable(listed+":8443", listedInside+":8443")))
	raw := func(target string) string {
		c := dialFrom(t, loopback, l.gatewayAddr())
		_, err := io.WriteString(c, connectTo(target))
		require.NoError(t, err)
		b, err := io.ReadAll(c)
		require.NoError(t, err)
		return string(b)
	}
	reasons := func() map[string]string {
		out := map[string]string{}
		for _, line := range l.log.lines(t) {
			if line["msg"] == "egress refused" {
				out[line["host"].(string)] = line["reason"].(string)
			}
		}
		return out
	}
	assert.Equal(t, raw(missing+":8443"), raw(otherName+":8443"), "a name the hosts do not name")
	assert.Equal(t, raw(listedInside+":8443"), raw(listed+":8443"), "a name of the hosts")
	assert.Equal(t, raw("10.1.2.3:8443"), raw(publicAddr.String()+":8443"), "an address")
	for _, h := range []string{otherName, listed, publicAddr.String()} {
		assert.Contains(t, reasons()[h], "on a port not open there", h)
	}

	l.setNow(time.Now().Add(time.Hour))
	l.fail(errors.New("server misbehaving"), "ip4", "ip6")
	l.look()
	l.names["free.example.net"] = []netip.Addr{publicAddr2}
	assert.Equal(t, raw(missing+":8443"), raw("free.example.net:8443"))
	assert.Equal(t, raw("10.1.2.3:8443"), raw(publicAddr2.String()+":8443"))
	for _, h := range []string{"free.example.net", publicAddr2.String()} {
		assert.Contains(t, reasons()[h], "addresses are not known", h)
	}
}

// A query names no port, so DNS answers a limited name's address, and the connection is checked.
func TestLimitedName_ChangesNoDNSAnswer(t *testing.T) {
	l := newLimited(t, nil, 443)
	l.names[otherName] = []netip.Addr{publicAddr}
	require.NoError(t, l.gw.SetTable(onlineTable()))
	assert.Len(t, l.ask("udp", otherName, dns.TypeA).Answer, 1, "while the name is not known")
	l.leadsTo(publicAddr)
	l.look()
	assert.Len(t, l.ask("udp", otherName, dns.TypeA).Answer, 1, "once the address is the name's")
}

func TestDefaultLookupLimited_AsksForOneFamilyAndSaysWhenTheNameHasNoAddress(t *testing.T) {
	before := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = before })
	asked := map[string]bool{}
	var mu sync.Mutex
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		asked[r.Question[0].Name+" "+dns.TypeToString[r.Question[0].Qtype]] = true
		mu.Unlock()
		reply := new(dns.Msg).SetReply(r)
		if r.Question[0].Name == "absent." {
			reply.Rcode = dns.RcodeNameError
		} else if r.Question[0].Qtype == dns.TypeAAAA {
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP("93.184.215.10")}}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = pc.Close() })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	for _, network := range []string{"ip4", "ip6"} {
		_, err := gateway.DefaultLookupLimited(t.Context(), network, "absent")
		var d *net.DNSError
		require.ErrorAs(t, err, &d)
		assert.True(t, d.IsNotFound)
	}
	_, err = gateway.DefaultLookupLimited(t.Context(), "ip6", "mapped.example.com")
	var a *net.AddrError
	assert.ErrorAs(t, err, &a, "addresses of the other family alone")
	mu.Lock()
	defer mu.Unlock()
	assert.ElementsMatch(t, []string{"absent. A", "absent. AAAA", "mapped.example.com. AAAA"}, slices.Collect(maps.Keys(asked)))
}
