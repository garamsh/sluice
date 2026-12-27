package gateway_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
)

// The tests of a program that knows no proxy, for a workspace that is not on the internet (sluice ADR
// 0029): it connects to an address, which the host's firewall sends to the transparent TCP listener.

const database = "db.example.com"

var privateAddr = netip.MustParseAddr("10.1.2.3")

// goes connects to port of a as such a program does, and reports whether the destination answered.
func (o *online) goes(a netip.Addr, port uint16) bool {
	o.to(a, port)
	return o.answered(o.addr(tcpPort), get("x"))
}

func TestTunnel_AProgramThatKnowsNoProxyReachesANameItLookedUpOnItsPortAlone(t *testing.T) {
	o := newOnline(t, true)
	o.resolvesTo(database, publicAddr)
	o.resolvesTo("web.example.com", publicAddr2)
	require.NoError(t, o.gw.SetTable(table(database+":5432", "web.example.com")))
	assert.False(t, o.goes(publicAddr, 5432), "before it was answered the address for a name")

	require.Len(t, o.ask("udp", database, dns.TypeA).Answer, 1)
	require.Len(t, o.ask("udp", "web.example.com", dns.TypeA).Answer, 1)
	assert.Empty(t, o.dials(), "an answer connects nowhere")
	assert.True(t, o.goes(publicAddr, 5432))
	assert.True(t, o.goes(netip.MustParseAddr("::ffff:"+publicAddr.String()), 5432), "the listener may give the address mapped into IPv6")
	assert.False(t, o.goes(publicAddr, 5433), "another port of the name's address")
	assert.False(t, o.goes(publicAddr2, 5432), "the port at another name's address")
	assert.False(t, o.goes(netip.MustParseAddr("93.184.215.99"), 5432), "an address no name was answered with")
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr, 5432), netip.AddrPortFrom(publicAddr, 5432)}, o.dials())

	require.NoError(t, o.gw.SetTable(table("web.example.com")))
	assert.False(t, o.goes(publicAddr, 5432), "the table no longer names it, and it was answered before")
}

func TestTunnel_APrivateDestinationIsOpenOnlyWhereBothListsNameItInFull(t *testing.T) {
	private := privateAddr.String() + ":5432"
	for name, tt := range map[string]struct {
		hosts, internal []string
		open            bool
	}{
		"a name in both":                {[]string{database + ":5432"}, []string{database + ":5432"}, true},
		"a name in hosts alone":         {[]string{database + ":5432"}, nil, false},
		"a name in internal alone":      {[]string{"web.example.com"}, []string{database + ":5432"}, false},
		"a wildcard in hosts":           {[]string{"*.example.com:5432"}, []string{database + ":5432"}, false},
		"the name on another port":      {[]string{database + ":5432"}, []string{database + ":5433"}, false},
		"the address in both":           {[]string{private}, []string{private}, true},
		"the address in hosts alone":    {[]string{private}, nil, false},
		"the address in internal alone": {[]string{"web.example.com"}, []string{private}, false},
		"the address on another port":   {[]string{private}, []string{privateAddr.String() + ":5433"}, false},
		"the address beside it":         {[]string{"10.1.2.4:5432"}, []string{"10.1.2.4:5432"}, false},
		"the name for the address":      {[]string{private}, []string{database + ":5432"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOnline(t, true)
			o.resolvesTo(database, privateAddr)
			require.NoError(t, o.gw.SetTable(internalTable(tt.internal, tt.hosts...)))
			o.ask("udp", database, dns.TypeA)
			assert.Equal(t, tt.open, o.goes(privateAddr, 5432), "with no proxy")
			byName := o.answered(o.gatewayAddr(), connectTo(database+":5432"), get("x"))
			byAddress := o.answered(o.gatewayAddr(), connectTo(private), get("x"))
			assert.Equal(t, tt.open, byName || byAddress, "by CONNECT")
			if !tt.open {
				assert.Empty(t, o.dials())
			}
		})
	}
}

// Every address the check refuses is written in full in both lists, and so named as far as a table can.
func TestTunnel_AnAddressInBothListsOpensNoneThatIsClosedToEveryDestination(t *testing.T) {
	opened := map[string]bool{"private": true, "private, 172.16/12": true, "private, 192.168/16": true, "shared": true, "unique local": true,
		"NAT64": true, "the caller's public range": true, "on the host's network": true}
	for name, addr := range refusedAddresses {
		a := netip.MustParseAddr(addr)
		if a.Is4In6() {
			continue // no table takes it
		}
		t.Run(name, func(t *testing.T) {
			o := newOnline(t, true, func(c *gateway.Config) { c.FakeIP = netip.MustParsePrefix("198.18.0.0/15") })
			var named []string
			for _, port := range []uint16{80, 443, 5432, 8080, 8443} {
				named = append(named, netip.AddrPortFrom(a, port).String())
			}
			for _, internet := range []bool{false, true} {
				tb := internalTable(named, named...)
				tb.Workspaces[0].Internet = internet
				require.NoError(t, o.gw.SetTable(tb))
				for what, way := range o.byAddress(a) {
					assert.Equal(t, opened[name], way(), "%s, on the internet: %v", what, internet)
				}
			}
			if !opened[name] {
				assert.Empty(t, o.dials())
			}
		})
	}
}

func TestTunnel_APublicAddressInHostsIsReachedByEveryWayOnItsPortsAlone(t *testing.T) {
	o := newOnline(t, true)
	at := func(a netip.Addr) []string {
		var out []string
		for _, port := range []uint16{80, 443, 5432, 8080, 8443} {
			out = append(out, netip.AddrPortFrom(a, port).String())
		}
		return out
	}
	require.NoError(t, o.gw.SetTable(table(at(publicAddr)...)))
	for what, way := range o.byAddress(publicAddr) {
		assert.True(t, way(), what)
	}
	for what, way := range o.byAddress(publicAddr2) {
		assert.False(t, way(), "another address: %s", what)
	}
	assert.False(t, o.goes(publicAddr, 5433), "another port")
	assert.Empty(t, o.ask("udp", publicAddr.String(), dns.TypeA).Answer, "it is no name to look up")
}

// The answer a program holds may be old: the name decides, as it leads now.
func TestTunnel_ANameThatMovedLeadsWhereItIsNow(t *testing.T) {
	o := newOnline(t, true)
	o.resolvesTo(database, publicAddr2, publicAddr)
	require.NoError(t, o.gw.SetTable(table(database+":5432")))
	require.Len(t, o.ask("udp", database, dns.TypeA).Answer, 2)
	at := func(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, 5432) }
	require.True(t, o.goes(publicAddr, 5432))
	assert.Equal(t, []netip.AddrPort{at(publicAddr)}, o.dials(), "the one of its addresses the program chose")

	o.resolvesTo(database, publicAddr2)
	require.True(t, o.goes(publicAddr, 5432))
	assert.Equal(t, []netip.AddrPort{at(publicAddr), at(publicAddr2)}, o.dials(), "an address the name left is reached no longer")

	for name, a := range map[string]string{"private": "10.1.2.3", "loopback": "127.0.0.1", "a workspace's": "10.88.0.5", "the host's own": "93.184.215.7"} {
		o.resolvesTo(database, netip.MustParseAddr(a))
		assert.False(t, o.goes(publicAddr, 5432), name)
	}
	assert.Len(t, o.dials(), 2)
}

// Two names of hosts were answered with one address, and which of them a program holds it for cannot be
// told: a name that has moved takes no connection to the address with it.
func TestTunnel_OfSeveralNamesAtAnAddressOneThatStillLeadsThereIsMeant(t *testing.T) {
	const partner = "x.partner.example.org"
	at := func(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, 5432) }
	for what, host := range map[string]string{"a wildcard": "*.partner.example.org:5432", "a name": partner + ":5432"} {
		t.Run(what, func(t *testing.T) {
			o := newOnline(t, true)
			o.resolvesTo(database, publicAddr)
			o.resolvesTo(partner, publicAddr)
			tb := table(database+":5432", host)
			require.NoError(t, o.gw.SetTable(tb))
			require.Len(t, o.ask("udp", database, dns.TypeA).Answer, 1)
			require.Len(t, o.ask("udp", partner, dns.TypeA).Answer, 1)
			o.resolvesTo(partner, publicAddr2)
			require.True(t, o.goes(publicAddr, 5432))
			assert.Equal(t, []netip.AddrPort{at(publicAddr)}, o.dials(), "the name answered last has moved")
			assert.Equal(t, database, o.waitLine("egress tunnel")["host"])

			o.resolvesTo(partner, publicAddr2, publicAddr)
			o.fixture.mu.Lock()
			o.failDial[publicAddr] = true
			o.fixture.mu.Unlock()
			assert.False(t, o.goes(publicAddr, 5432))
			assert.NotContains(t, o.dials(), at(publicAddr2), "a name that leads there takes it to no other of its addresses")
			o.fixture.mu.Lock()
			o.failDial[publicAddr] = false
			o.fixture.mu.Unlock()

			o.resolvesTo(partner, publicAddr2)
			o.resolvesTo(database, publicAddr2)
			before := len(o.dials())
			assert.False(t, o.goes(publicAddr, 5432), "none leads there now")
			assert.Len(t, o.dials(), before)
			tb.Workspaces[0].Internet = true
			require.NoError(t, o.gw.SetTable(tb))
			require.True(t, o.goes(publicAddr, 5432), "on the internet the address itself is reached")
			assert.Equal(t, at(publicAddr), o.dials()[before])
		})
	}
}

func TestTunnel_ANameOnAnotherPortCountsAmongThoseAtAnAddress(t *testing.T) {
	const other = "x.other.example.org"
	o := newOnline(t, true)
	o.resolvesTo(database, publicAddr)
	o.resolvesTo(other, publicAddr)
	require.NoError(t, o.gw.SetTable(table(database+":443", "*.other.example.org:5432")))
	require.Len(t, o.ask("udp", database, dns.TypeA).Answer, 1)
	require.Len(t, o.ask("udp", other, dns.TypeA).Answer, 1)
	require.True(t, o.goes(publicAddr, 5432), "control: the name on this port leads to the address")
	o.resolvesTo(other, publicAddr2)
	assert.False(t, o.goes(publicAddr, 5432))
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr, 5432)}, o.dials())
}

// The names looked up for connections to an address count with the workspace's DNS queries.
func TestTunnel_TheNamesAWorkspaceHasLookedUpAtOnceAreBounded(t *testing.T) {
	const most, each = 128, 16
	var slow atomic.Bool
	release := make(chan struct{})
	o := newOnline(t, true, func(c *gateway.Config) {
		c.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if slow.Load() && strings.HasSuffix(host, ".example.com") {
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return []netip.Addr{publicAddr}, nil
		}
	})
	require.NoError(t, o.gw.SetTable(with(table("*.example.com:5432"), egressapi.Workspace{ID: wsB, Source: second, Hosts: []string{"*.example.net:5432"}})))
	asks := func(from netip.Addr, name string) *dns.Msg {
		c := &dns.Client{Net: "udp", Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: from.AsSlice()}}}
		r, _, err := c.Exchange(new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA), o.udpAddr())
		require.NoError(t, err)
		return r
	}
	for i := range each {
		require.Len(t, asks(loopback, fmt.Sprintf("n%d.example.com", i)).Answer, 1)
		require.Len(t, asks(second, fmt.Sprintf("n%d.example.net", i)).Answer, 1)
	}
	o.to(publicAddr, 5432)
	queries := func() int { _, n := o.gw.Held(workspaceID); return n }
	require.Eventually(t, func() bool { return queries() == 0 }, 5*time.Second, time.Millisecond)
	slow.Store(true)
	ask := func(want int) {
		c, err := net.Dial("udp", o.udpAddr())
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		b, err := new(dns.Msg).SetQuestion("one.example.com.", dns.TypeA).Pack()
		require.NoError(t, err)
		_, err = c.Write(b)
		require.NoError(t, err)
		require.Eventually(t, func() bool { return queries() == want }, 5*time.Second, time.Millisecond)
	}
	ask(1)
	const full = most/each - 1
	for i := range full {
		dialFrom(t, loopback, o.addr(tcpPort))
		require.Eventually(t, func() bool { return queries() == 1+(i+1)*each }, 5*time.Second, time.Millisecond)
	}

	closed := func(c net.Conn) bool {
		require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err := c.Read(make([]byte, 1))
		return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
	}
	assert.True(t, closed(dialFrom(t, loopback, o.addr(tcpPort))), "one more connection is closed at once")
	assert.Equal(t, 1+full*each, queries(), "and holds no place, though some were free")
	for n := 1 + full*each; n < most; n++ {
		ask(n + 1)
	}
	assert.Empty(t, o.dials())
	assert.Equal(t, dns.RcodeServerFailure, asks(loopback, "one.example.com").Rcode, "a query counts with them")
	o.gw.LogLimited()
	require.Len(t, o.limitedLines(), 1)
	assert.Equal(t, map[string]any{tooMany: 2.0}, o.limitedLines()[0]["reasons"], "the connection and the query")

	assert.Len(t, asks(second, "one.example.net").Answer, 1, "another workspace's query is answered")
	c := dialFrom(t, second, o.addr(tcpPort))
	_, err := io.WriteString(c, get("x"))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err, "and its connection is carried")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	close(release)
	require.Eventually(t, func() bool { return queries() == 0 }, 5*time.Second, time.Millisecond)
	assert.True(t, o.goes(publicAddr, 5432), "the ones that ended leave their places")
}

// A name that internet alone admits is not remembered, so one name of hosts at its address may not be the
// one a program looked up.
func TestTunnel_OnTheInternetOneNameAtAnAddressTakesNoConnectionElsewhere(t *testing.T) {
	const partner, elsewhere = "x.partner.example.org", "db.elsewhere.example.net"
	at := func(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, 5432) }
	o := newOnline(t, true)
	tb := table("*.partner.example.org:5432")
	tb.Workspaces[0].Internet = true
	require.NoError(t, o.gw.SetTable(tb))
	o.resolvesTo(partner, publicAddr)
	o.resolvesTo(elsewhere, publicAddr)
	require.Len(t, o.ask("udp", partner, dns.TypeA).Answer, 1)
	o.resolvesTo(partner, publicAddr2)
	require.Len(t, o.ask("udp", elsewhere, dns.TypeA).Answer, 1)
	require.True(t, o.goes(publicAddr, 5432))
	assert.Equal(t, []netip.AddrPort{at(publicAddr)}, o.dials(), "the name of hosts has moved")

	o.resolvesTo(partner, publicAddr2, publicAddr)
	o.fixture.mu.Lock()
	o.failDial[publicAddr] = true
	o.fixture.mu.Unlock()
	assert.False(t, o.goes(publicAddr, 5432))
	assert.NotContains(t, o.dials(), at(publicAddr2), "the name of hosts is at another address too")
}

func TestTunnel_AConnectionLooksUpSomeOfTheNamesAtItsAddress(t *testing.T) {
	o := newOnline(t, true)
	require.NoError(t, o.gw.SetTable(table("*.example.com:5432")))
	for i := range 40 {
		name := fmt.Sprintf("n%d.example.com", i)
		o.resolvesTo(name, publicAddr)
		require.Len(t, o.ask("udp", name, dns.TypeA).Answer, 1)
	}
	o.fixture.mu.Lock()
	o.resolves = nil
	o.fixture.mu.Unlock()
	require.True(t, o.goes(publicAddr, 5432))
	o.fixture.mu.Lock()
	defer o.fixture.mu.Unlock()
	assert.Len(t, o.resolves, 16)
	assert.Contains(t, o.resolves, "n39.example.com", "those answered last")
}

func TestTunnel_AWorkspaceTakenOutOfTheTableLeavesNoAnsweredName(t *testing.T) {
	o := newOnline(t, true)
	o.resolvesTo(database, publicAddr)
	tb := table(database + ":5432")
	require.NoError(t, o.gw.SetTable(tb))
	require.Len(t, o.ask("udp", database, dns.TypeA).Answer, 1)
	require.True(t, o.goes(publicAddr, 5432))
	without := tb
	without.Workspaces = nil
	require.NoError(t, o.gw.SetTable(without))
	require.NoError(t, o.gw.SetTable(tb))
	assert.False(t, o.goes(publicAddr, 5432))
}

func TestTunnel_ALimitedNamesAddressStaysClosedOnItsOtherPorts(t *testing.T) {
	l := newLimited(t, []netip.Addr{publicAddr}, 443)
	l.resolvesTo(database, publicAddr)
	addr := publicAddr.String()
	require.NoError(t, l.gw.SetTable(table(database+":5432", addr+":5433", addr+":443")))
	require.Len(t, l.ask("udp", database, dns.TypeA).Answer, 1)
	assert.False(t, l.goes(publicAddr, 5432), "by a name")
	assert.False(t, l.goes(publicAddr, 5433), "by the address")
	assert.Empty(t, l.dials())
	assert.True(t, l.byAddress(publicAddr)["CONNECT to 443"](), "control: the port it publishes")

	l.leadsTo(publicAddr2)
	l.look()
	l.resolvesTo(database, publicAddr6)
	require.NoError(t, l.gw.SetTable(table(database+":5432")))
	assert.True(t, l.goes(publicAddr, 5432), "control: at an address that is not the limited name's")
}

func TestTunnel_TheHostABoundSecretGoesToIsOpenedOnAnyPort(t *testing.T) {
	o := newOnline(t, true)
	is := newIssuer(t)
	o.roots.AddCert(is.cert)
	o.resolvesTo("api.github.com", publicAddr)
	o.serveEchoTLS(is, "api.github.com")
	ref := egressapi.SecretRef{Caller: "body", Name: "github"}
	tb := table("api.github.com:8443")
	tb.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "GH_TOKEN", Secret: ref}}
	tb.Secrets = []egressapi.Secret{secret{Value: marker + "github"}.seal(ref, "api.github.com:8443")}
	require.NoError(t, o.gw.SetTable(tb))
	require.Len(t, o.ask("udp", "api.github.com", dns.TypeA).Answer, 1)
	o.to(publicAddr, 8443)

	pem, ok := o.gw.Authority(workspaceID)
	require.True(t, ok)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", o.addr(tcpPort))
		}}}
	status, got, raw := do(t, hc, newRequest(t, http.MethodGet, "https://api.github.com:8443/user", "", "Authorization", "Bearer GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, raw)
	assert.Equal(t, "Bearer "+marker+"github", got.Header.Get("Authorization"))
}

func TestTunnel_AWithdrawnRightEndsTheOpenConnection(t *testing.T) {
	address := privateAddr.String() + ":5433"
	both := []string{database + ":5432", address}
	for name, tt := range map[string]struct {
		port            uint16
		internal, hosts []string
	}{
		"a name out of hosts":        {5432, both, []string{address}},
		"a name out of internal":     {5432, []string{address}, both},
		"an address out of hosts":    {5433, both, []string{database + ":5432"}},
		"an address out of internal": {5433, []string{database + ":5432"}, both},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOnline(t, true)
			far, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = far.Close() })
			go echo(far)
			o.mu.Lock()
			o.target = far.Addr().String()
			o.mu.Unlock()
			o.resolvesTo(database, privateAddr)
			require.NoError(t, o.gw.SetTable(internalTable(both, both...)))
			require.Len(t, o.ask("udp", database, dns.TypeA).Answer, 1)
			o.to(privateAddr, tt.port)
			c, err := net.Dial("tcp", o.addr(tcpPort))
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
			r := bufio.NewReader(c)
			carries := func() bool {
				_, _ = io.WriteString(c, "ping\n")
				l, err := r.ReadString('\n')
				return err == nil && l == "ping\n"
			}
			require.True(t, carries())
			require.NoError(t, o.gw.SetTable(internalTable(both, both...)))
			require.True(t, carries(), "control: the same table again")
			require.NoError(t, o.gw.SetTable(internalTable(tt.internal, tt.hosts...)))
			assert.False(t, carries())
		})
	}
}

func TestTunnel_AnInternalDestinationIsReachedOnlyAtAnAddressSetForIt(t *testing.T) {
	private := privateAddr.String() + ":5432"
	for by, entry := range map[string]string{"a name": database + ":5432", "an address": private} {
		for name, tt := range map[string]struct {
			set  []string
			open bool
		}{"the address": {[]string{privateAddr.String()}, true}, "another": {[]string{otherAddr}, false}, "none": {[]string{}, false}, "no field": {nil, true}} {
			t.Run(by+", "+name, func(t *testing.T) {
				o := newOnline(t, true)
				tb := internalTable([]string{entry}, entry)
				// The name is answered before its address is taken out, so that the program holds it.
				o.resolvesTo(database, privateAddr)
				require.NoError(t, o.gw.SetTable(tb))
				o.ask("udp", database, dns.TypeA)
				if tt.set != nil {
					tb.Workspaces[0].InternalAddresses = map[string][]string{entry: tt.set}
				}
				require.NoError(t, o.gw.SetTable(tb))
				assert.Equal(t, tt.open, o.goes(privateAddr, 5432))
				assert.Equal(t, tt.open, len(o.dials()) == 1)
				assert.Equal(t, tt.open, len(refusedIn(t, o.fixture, strings.TrimSuffix(entry, ":5432"), nil)) == 0)
			})
		}
	}
}
