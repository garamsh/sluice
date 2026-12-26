package gateway_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/provider/brokertest"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

const tcpPort uint16 = 9000

// online is a checked whose gateway has the transparent TCP listener as well, and reads at every
// redirected connection the original destination the test sets.
type online struct {
	*checked
	dst atomic.Pointer[netip.AddrPort]
}

func newOnline(t *testing.T, on bool, with ...func(*gateway.Config)) *online {
	o := &online{}
	o.checked = newChecked(t, on, ok, append([]func(*gateway.Config){func(c *gateway.Config) {
		c.TCPPort = tcpPort
		c.OriginalDst = func(net.Conn) (netip.AddrPort, error) {
			if d := o.dst.Load(); d != nil {
				return *d, nil
			}
			return netip.AddrPort{}, errors.New("no original destination")
		}
	}}, with...)...)
	return o
}

// to sets the original destination of the connections that follow.
func (o *online) to(a netip.Addr, port uint16) {
	d := netip.AddrPortFrom(a, port)
	o.dst.Store(&d)
}

// byAddress are the ways a connection made to an address leaves by, each reporting whether the
// destination answered.
func (o *online) byAddress(a netip.Addr) map[string]func() bool {
	at := func(port uint16) string { return netip.AddrPortFrom(a, port).String() }
	return map[string]func() bool{
		"CONNECT to 443":          func() bool { return o.answered(o.gatewayAddr(), connectTo(at(443)), get("x")) },
		"CONNECT to another port": func() bool { return o.answered(o.gatewayAddr(), connectTo(at(8443)), get("x")) },
		"an http:// URL": func() bool {
			return o.answered(o.gatewayAddr(), "GET http://"+at(8080)+"/ HTTP/1.1\r\nHost: "+at(8080)+"\r\n\r\n")
		},
		"transparent HTTP whose Host is the address": func() bool { o.to(a, 80); return o.answered(o.addr(httpPort), get(at(80))) },
		"transparent HTTP with no Host":              func() bool { o.to(a, 80); return o.answered(o.addr(httpPort), "GET / HTTP/1.0\r\n\r\n") },
		"transparent TLS with no server name":        func() bool { o.to(a, 443); return o.answeredTLS("") },
		"transparent TCP":                            func() bool { o.to(a, 5432); return o.answered(o.addr(tcpPort), get("x")) },
	}
}

// onlineTable is table(hosts...) whose workspace is on the internet.
func onlineTable(hosts ...string) egressapi.Table {
	t := table(hosts...)
	t.Workspaces[0].Internet = true
	return t
}

func TestInternet_ReachesAPublicAddressTheHostsDoNotNameByEveryWay(t *testing.T) {
	for name, internet := range map[string]bool{"off": false, "on": true} {
		t.Run(name, func(t *testing.T) {
			o := newOnline(t, true)
			o.names["web.example.org"] = []netip.Addr{publicAddr}
			tb := onlineTable("other.example.net")
			tb.Workspaces[0].Internet = internet
			require.NoError(t, o.gw.SetTable(tb))
			for what, way := range o.ways() {
				assert.Equal(t, internet, way("web.example.org"), "by a name: %s", what)
			}
			for what, way := range o.byAddress(publicAddr) {
				assert.Equal(t, internet, way(), "by the address: %s", what)
			}
			assert.Len(t, o.ask("udp", "web.example.org", dns.TypeA).Answer, map[bool]int{false: 0, true: 1}[internet], "DNS")
		})
	}
}

func TestInternet_ReachesNoRefusedAddressByANameOrTheAddress(t *testing.T) {
	for name, addr := range refusedAddresses {
		t.Run(name, func(t *testing.T) {
			a := netip.MustParseAddr(addr)
			for _, on := range []bool{false, true} {
				o := newOnline(t, on)
				o.names[inside] = []netip.Addr{a}
				tb := onlineTable()
				tb.Workspaces[0].Internal = []string{inside + ":443", inside + ":8443", inside + ":80"}
				require.NoError(t, o.gw.SetTable(tb))
				for what, way := range o.ways() {
					assert.Equal(t, !on, way(inside), "%s, the check on: %v", what, on)
				}
				for what, way := range o.byAddress(a) {
					assert.Equal(t, !on, way(), "%s, the check on: %v", what, on)
				}
				if on {
					assert.Empty(t, o.dials(), "nothing is dialed")
				}
			}
		})
	}
}

func TestInternet_ReachesNoPort25(t *testing.T) {
	for _, port := range []uint16{25, 26} {
		o := newOnline(t, true)
		o.names["mail.example.org"] = []netip.Addr{publicAddr}
		require.NoError(t, o.gw.SetTable(onlineTable()))
		o.to(publicAddr, port)
		at := netip.AddrPortFrom(publicAddr, port)
		named := "mail.example.org:" + map[uint16]string{25: "25", 26: "26"}[port]
		for what, reached := range map[string]bool{
			"CONNECT by a name":       o.answered(o.gatewayAddr(), connectTo(named), get("x")),
			"CONNECT by the address":  o.answered(o.gatewayAddr(), connectTo(at.String()), get("x")),
			"an http:// URL":          o.answered(o.gatewayAddr(), "GET http://"+named+"/ HTTP/1.1\r\nHost: "+named+"\r\n\r\n"),
			"transparent TCP":         o.answered(o.addr(tcpPort), get("x")),
			"transparent TLS, no SNI": o.answeredTLS(""),
			"transparent HTTP":        o.answered(o.addr(httpPort), get(publicAddr.String())),
		} {
			assert.Equal(t, port != 25, reached, "%s to port %d", what, port)
		}
	}
}

func TestInternet_TransparentTCPServesNoOtherWorkspaceAndNoUnreadableDestination(t *testing.T) {
	o := newOnline(t, true)
	o.to(publicAddr, 5432)
	require.NoError(t, o.gw.SetTable(onlineTable()))
	require.True(t, o.answered(o.addr(tcpPort), get("x")), "control: a workspace on the internet")
	line := o.waitLine("egress tunnel")
	assert.Equal(t, "TCP", line["method"])
	assert.Equal(t, publicAddr.String(), line["host"])
	assert.EqualValues(t, 5432, line["port"])

	o.dst.Store(nil)
	assert.False(t, o.answered(o.addr(tcpPort), get("x")), "a connection whose original destination cannot be read")
	o.to(publicAddr, 5432)
	require.NoError(t, o.gw.SetTable(table("web.example.org:5432")))
	assert.False(t, o.answered(o.addr(tcpPort), get("x")), "a workspace that is not on the internet")
	none := onlineTable()
	none.Workspaces[0].Source = netip.MustParseAddr("127.0.0.2")
	require.NoError(t, o.gw.SetTable(none))
	assert.False(t, o.answered(o.addr(tcpPort), get("x")), "a source of no workspace")
	assert.Len(t, o.dials(), 1)
}

// A secret goes only to a host the workspace's hosts name: to any other, on the internet, the
// placeholder goes as it is through a tunnel and is refused in a request the gateway reads.
func TestInternet_PutsNoSecretInForAHostTheWorkspacesHostsDoNotName(t *testing.T) {
	broker := func(hosts []string) egressapi.Secret {
		return egressapi.Secret{SecretRef: github, Hosts: hosts, Provider: egressapi.ProviderBroker, Connection: "github"}
	}
	fixed := func(hosts []string) egressapi.Secret { return secret{Value: value}.seal(github, hosts...) }
	for name, of := range map[string]func([]string) egressapi.Secret{"a fixed secret": fixed, "a connection": broker} {
		t.Run(name, func(t *testing.T) {
			s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
				a := brokertest.Default(n)
				a.Hosts = []string{"*.github.com"}
				return a, nil
			}}
			b, err := provider.NewBroker(brokertest.ServeUnix(t, s), "", "", discard)
			require.NoError(t, err)
			t.Cleanup(func() { _ = b.Close() })
			f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Broker = b })
			is := newIssuer(t)
			f.roots.AddCert(is.cert)
			f.names["api.github.com"] = []netip.Addr{publicAddr}
			hits := f.serveEchoTLS(is, "api.github.com")
			set := func(secretHosts []string, hosts ...string) {
				tb := onlineTable(hosts...)
				tb.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "GH_TOKEN", Secret: github}}
				tb.Secrets = []egressapi.Secret{of(secretHosts)}
				require.NoError(t, f.gw.SetTable(tb))
			}
			request := func(url string) (int, echoed) {
				status, got, _ := do(t, f.client(), newRequest(t, http.MethodGet, url, "", "Authorization", "GH_TOKEN"))
				return status, got
			}

			set([]string{"*.github.com"}, "api.github.com")
			status, got := request("https://api.github.com/x")
			require.Equal(t, http.StatusOK, status)
			require.NotEqual(t, "GH_TOKEN", got.Header.Get("Authorization"), "control: a host both name")

			for what, c := range map[string]struct {
				secretHosts, hosts []string
				status             int
			}{
				"the secret's hosts alone name it":    {[]string{"*.github.com"}, []string{"web.example.org"}, http.StatusOK},
				"the workspace's hosts alone name it": {[]string{"uploads.github.com"}, []string{"api.github.com", "uploads.github.com"}, http.StatusForbidden},
			} {
				// The workspace keeps the CA the table before gave it, which names the host.
				set(c.secretHosts, c.hosts...)
				before := hits.Load()
				status, got, _ := do(t, f.clientTrusting(is, true), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
				assert.Equal(t, c.status, status, what)
				if status == http.StatusOK {
					assert.Equal(t, "GH_TOKEN", got.Header.Get("Authorization"), "%s: the placeholder goes as it is", what)
					before++
				}
				status, _ = request("http://api.github.com/x")
				assert.Equal(t, http.StatusForbidden, status, "%s: a request the gateway reads is refused with its placeholder", what)
				assert.Equal(t, before, hits.Load(), what)
			}
		})
	}
}

func TestInternet_CarriesTransparentTLSUnreadToAHostTheSecretAloneNames(t *testing.T) {
	tr := newTransparent(t)
	is := newIssuer(t)
	tr.roots.AddCert(is.cert)
	tr.names["api.github.com"] = []netip.Addr{publicAddr}
	tr.serveEchoTLS(is, "api.github.com")
	tb := secretTable([]string{"api.github.com"}, secret{Value: value})
	require.NoError(t, tr.gw.SetTable(tb))
	both := tr.caPool()
	both.AddCert(is.cert)
	send := func() string {
		_, got, _ := do(t, tr.client(both), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		return got.Header.Get("Authorization")
	}
	require.Equal(t, value, send(), "control: a host both name")
	tb.Workspaces[0].Hosts, tb.Workspaces[0].Internet = nil, true
	require.NoError(t, tr.gw.SetTable(tb))
	assert.Equal(t, "GH_TOKEN", send(), "the workspace keeps its CA, and the gateway opens no TLS with it")
}

// Two workspaces use one connection, each for hosts of its own: each one's token goes to its own
// hosts, by its own placeholder, and never to the other's.
func TestInternet_KeepsOneConnectionsHostsAndTokensApartByWorkspace(t *testing.T) {
	s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
		a := brokertest.Default(n)
		a.Hosts = []string{"*.github.com"}
		return a, nil
	}}
	bk, err := provider.NewBroker(brokertest.ServeUnix(t, s), "", "", discard)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bk.Close() })
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Broker = bk })
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"], f.names["uploads.github.com"] = []netip.Addr{publicAddr}, []netip.Addr{publicAddr}
	f.serveEchoTLS(is, "*.github.com")
	dir := socketDir(t)
	a, b := socketWorkspace(dir, wsA, "api.github.com", "uploads.github.com"), socketWorkspace(dir, wsB, "api.github.com", "uploads.github.com")
	a.Internet, b.Internet = true, true
	forA, forB := egressapi.SecretRef{Caller: "c", Name: "github-a"}, egressapi.SecretRef{Caller: "c", Name: "github-b"}
	a.Bindings = []egressapi.Binding{{Placeholder: "TOKEN_A", Secret: forA}}
	b.Bindings = []egressapi.Binding{{Placeholder: "TOKEN_B", Secret: forB}}
	tb := socketTable(a, b)
	tb.Secrets = []egressapi.Secret{
		{SecretRef: forA, Hosts: []string{"api.github.com"}, Provider: egressapi.ProviderBroker, Connection: "github"},
		{SecretRef: forB, Hosts: []string{"uploads.github.com"}, Provider: egressapi.ProviderBroker, Connection: "github"}}
	require.NoError(t, f.gw.SetTable(tb))
	send := func(w egressapi.Workspace, host, placeholder string) (int, string) {
		status, got, _ := do(t, proxyOn(w.Socket), newRequest(t, http.MethodGet, "http://"+host+"/x", "", "Authorization", placeholder))
		return status, got.Header.Get("Authorization")
	}

	status, got := send(a, "api.github.com", "TOKEN_A")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "Bearer "+brokertest.Marker+"1", got)
	status, got = send(b, "uploads.github.com", "TOKEN_B")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "Bearer "+brokertest.Marker+"2", got, "the second workspace's token is one of its own")

	status, _ = send(a, "uploads.github.com", "TOKEN_A")
	assert.NotEqual(t, http.StatusOK, status, "the hosts are the other workspace's")
	status, got = send(a, "api.github.com", "TOKEN_B")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "TOKEN_B", got, "another workspace's placeholder is text")
	assert.Len(t, s.Requests(), 2)
}

// clientTrusting is a client through f's proxy that trusts the destination's issuer, and with ca the
// workspace's CA too, so that a request does not fail for being tunnelled or intercepted.
func (f *fixture) clientTrusting(is issuer, ca bool) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(is.cert)
	if ca {
		pem, ok := f.gw.Authority(workspaceID)
		require.True(f.t, ok, "the gateway holds no CA for the workspace")
		require.True(f.t, roots.AppendCertsFromPEM(pem))
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: f.gatewayAddr()}), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
}
