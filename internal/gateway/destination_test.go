package gateway_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
)

// The tests of the address check (sluice ADR 0019) dial a listener that answers, whatever address
// the gateway connects to, and each shows first that the destination is reached with the check off.

const inside = "inside.example.net"

// checked is a DNS fixture whose dialer reaches answers, a plain HTTP server, at every address.
type checked struct {
	*dnsFixture
	dialer *gateway.Dialer
}

// newChecked returns a checked whose gateway's address check is on or off; answer is the server's.
func newChecked(t *testing.T, on bool, answer http.HandlerFunc, with ...func(*gateway.Config)) *checked {
	c := &checked{dialer: gateway.NewDialer()}
	c.dnsFixture = newDNS(t, append([]func(*gateway.Config){func(conf *gateway.Config) { conf.Dialer = c.dialer }}, with...)...)
	srv := httptest.NewServer(answer)
	t.Cleanup(srv.Close)
	c.target = srv.Listener.Addr().String()
	if !on {
		c.gw.SkipAddressCheck()
	}
	return c
}

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "answered") }

// answered sends raws to addr one after the other, each once the last was answered with 200, and
// reports whether the destination's answer came back.
func (c *checked) answered(addr string, raws ...string) bool {
	conn, err := net.Dial("tcp", addr)
	require.NoError(c.t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(c.t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	br := bufio.NewReader(conn)
	last := ""
	for _, raw := range raws {
		_, err = io.WriteString(conn, raw)
		require.NoError(c.t, err)
		method, _, _ := strings.Cut(raw, " ")
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil || resp.StatusCode != http.StatusOK {
			return false
		}
		if method != http.MethodConnect {
			last = body(c.t, resp)
		}
	}
	return last == "answered"
}

// answeredTLS starts TLS for host at the transparent TLS listener and reports whether the
// destination, which speaks no TLS, answered it.
func (c *checked) answeredTLS(host string) bool {
	conn, err := net.Dial("tcp", c.addr(tlsPort))
	require.NoError(c.t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(c.t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	err = tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).Handshake()
	var plain tls.RecordHeaderError
	return errors.As(err, &plain)
}

// get is a request for / of host.
func get(host string) string { return "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n" }

// ways are the ways a workspace's connection leaves by, each to a host, and each reporting whether
// the destination answered.
func (c *checked) ways() map[string]func(host string) bool {
	return map[string]func(string) bool{
		"CONNECT to 443":          func(h string) bool { return c.answered(c.gatewayAddr(), connectTo(h+":443"), get(h)) },
		"CONNECT to another port": func(h string) bool { return c.answered(c.gatewayAddr(), connectTo(h+":8443"), get(h)) },
		"an http:// URL": func(h string) bool {
			return c.answered(c.gatewayAddr(), "GET http://"+h+"/ HTTP/1.1\r\nHost: "+h+"\r\n\r\n")
		},
		"transparent HTTP": func(h string) bool { return c.answered(c.addr(httpPort), get(h)) },
		"transparent TLS":  c.answeredTLS,
	}
}

// refusedAddresses holds one address or more of each range the check refuses for every destination
// a caller did not list, each IPv4 one in the forms IPv6 carries it in among them.
var refusedAddresses = map[string]string{
	"loopback": "127.0.0.1", "IPv6 loopback": "::1", "unspecified": "0.0.0.0", "IPv6 unspecified": "::", "this network": "0.1.2.3",
	"private": "10.1.2.3", "private, 172.16/12": "172.16.0.1", "private, 192.168/16": "192.168.1.1", "shared": "100.64.0.1",
	"unique local": "fd12::1", "link-local": "169.254.169.254", "IPv6 link-local": "fe80::1", "site-local": "fec0::1",
	"multicast": "224.0.0.1", "IPv6 multicast": "ff02::1", "broadcast": "255.255.255.255", "reserved": "240.0.0.1",
	"protocol assignments": "192.0.0.8", "documentation": "192.0.2.1", "6to4 relay": "192.88.99.1", "benchmarking": "198.18.0.1",
	"discard-only": "100::1", "IPv6 benchmarking": "2001:2::1", "ORCHID": "2001:10::1", "ORCHIDv2": "2001:20::1", "IPv6 documentation": "2001:db8::1",
	"IPv6 documentation, 3fff::/20": "3fff::1", "segment routing": "5f00::1", "a dummy prefix": "100:0:0:1::1", "IPv6 protocol assignments": "2001:1ff::1",
	"mapped": "::ffff:10.1.2.3", "IPv4-compatible": "::a01:203", "NAT64": "64:ff9b::a01:203", "local-use NAT64": "64:ff9b:1::a01:203",
	"6to4": "2002:a01:203::1", "Teredo": "2001:0:4136:e378:8000:63bf:3fff:fdd2",
	"the caller's public range": "34.118.230.1", "the host's own": "93.184.215.7", "a workspace's": "10.88.0.5", "the listen address": "10.88.0.1",
	"on the host's network": "93.184.215.6", "local-use NAT64 of a public address": "64:ff9b:1::5db8:d70e", "beside global unicast": "4000::1",
	"Azure's platform service": "168.63.129.16",
}

func TestGateway_ReachesNoRefusedAddressByAnyWay(t *testing.T) {
	hosts := []string{inside, inside + ":8443", inside + ":80"}
	for name, addr := range refusedAddresses {
		t.Run(name, func(t *testing.T) {
			a := netip.MustParseAddr(addr)
			qtype := dns.TypeAAAA
			if a.Unmap().Is4() {
				qtype = dns.TypeA
			}
			for _, on := range []bool{false, true} {
				c := newChecked(t, on, ok)
				c.names[inside] = []netip.Addr{a}
				require.NoError(t, c.gw.SetTable(table(hosts...)))
				for what, way := range c.ways() {
					assert.Equal(t, !on, way(inside), "%s, the check on: %v", what, on)
				}
				_, err := gateway.TokenClient(c.dialer, nil).Get("https://" + inside + "/token")
				require.Error(t, err, "the server speaks no TLS")
				if on {
					assert.Empty(t, c.dials(), "nothing is dialed, for a token provider either")
				} else {
					assert.Len(t, c.dials(), len(c.ways())+1, "control: the token provider is dialed with the check off")
				}
				r := c.ask("udp", inside, qtype)
				if on {
					assert.Equal(t, dns.RcodeRefused, r.Rcode)
					assert.Empty(t, r.Answer)
				} else {
					assert.Len(t, r.Answer, 1, "control: DNS answers it with the check off")
				}
			}
		})
	}
}

// A name that answers a public address first and an internal one next: a connection resolves once
// and goes to the address it checked, and the next connection is checked again.
func TestGateway_ConnectsToTheAddressItCheckedWhenANameChangesItsAnswer(t *testing.T) {
	private := netip.MustParseAddr("10.1.2.3")
	for _, on := range []bool{false, true} {
		var mu sync.Mutex
		asked := 0
		c := newChecked(t, on, ok, func(conf *gateway.Config) {
			conf.Resolve = func(context.Context, string) ([]netip.Addr, error) {
				mu.Lock()
				defer mu.Unlock()
				if asked++; asked == 1 {
					return []netip.Addr{publicAddr}, nil
				}
				return []netip.Addr{private}, nil
			}
		})
		require.NoError(t, c.gw.SetTable(table(inside)))
		way := c.ways()["CONNECT to 443"]
		assert.True(t, way(inside))
		assert.Equal(t, 1, asked, "a connection resolves its name once")
		assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr, 443)}, c.dials())
		if on {
			assert.False(t, way(inside), "the second answer is refused")
			assert.Len(t, c.dials(), 1)
		} else {
			assert.True(t, way(inside), "control: the second answer is reached with the check off")
		}
	}
}

func TestGateway_RefusesTheInternalAddressARedirectLeadsTo(t *testing.T) {
	for _, on := range []bool{false, true} {
		c := newChecked(t, on, func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "public.example.net" {
				http.Redirect(w, r, "http://"+inside+"/", http.StatusFound)
				return
			}
			_, _ = io.WriteString(w, "answered")
		})
		c.names["public.example.net"] = []netip.Addr{publicAddr}
		c.names[inside] = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
		require.NoError(t, c.gw.SetTable(table("public.example.net:80", inside+":80")))

		resp, err := c.transparent.client(nil).Get("http://public.example.net/")
		require.NoError(t, err)
		if on {
			assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.Len(t, c.dials(), 1, "the redirect alone is answered")
		} else {
			assert.Equal(t, "answered", body(t, resp), "control: the redirect is followed inside with the check off")
		}
		_ = resp.Body.Close()
	}
}

// internalTable is a table whose workspace may reach hosts and lists internal as internal.
func internalTable(internal []string, hosts ...string) egressapi.Table {
	t := table(hosts...)
	t.Workspaces[0].Internal = internal
	return t
}

func TestGateway_ReachesAnInternalAddressOnlyForADestinationInternalAndHostsBothName(t *testing.T) {
	all := []string{inside + ":443", inside + ":8443", inside + ":80"}
	open := map[string]string{"private": "10.1.2.3", "unique local": "fd12::1", "the caller's public range": "34.118.230.1", "on the host's network": "93.184.215.6"}
	for name, addr := range open {
		t.Run(name, func(t *testing.T) {
			a := netip.MustParseAddr(addr)
			tables := map[string]struct {
				table egressapi.Table
				want  bool
			}{
				"both name it":                {internalTable(all, inside, inside+":8443", inside+":80"), true},
				"hosts alone name it":         {internalTable(nil, all...), false},
				"hosts name it by a wildcard": {internalTable(all, "*.example.net", "*.example.net:8443", "*.example.net:80"), false},
				"internal names other ports":  {internalTable([]string{inside + ":9"}, all...), false},
			}
			for what, tt := range tables {
				c := newChecked(t, true, ok)
				c.names[inside] = []netip.Addr{a}
				require.NoError(t, c.gw.SetTable(tt.table))
				for by, way := range c.ways() {
					assert.Equal(t, tt.want, way(inside), "%s: %s", what, by)
				}
				qtype := dns.TypeA
				if a.Is6() {
					qtype = dns.TypeAAAA
				}
				assert.Equal(t, tt.want, len(c.ask("udp", inside, qtype).Answer) == 1, "%s: DNS", what)
			}
			c := newChecked(t, true, ok)
			c.names[inside] = []netip.Addr{a}
			require.NoError(t, c.gw.SetTable(internalTable(all, "other.example.net")))
			for by, way := range c.ways() {
				assert.False(t, way(inside), "internal alone names it: %s", by)
			}
		})
	}
}

// neverInternal are the addresses neither a workspace's internal destinations nor a model API's
// connection reaches.
var neverInternal = map[string]string{
	"loopback": "127.0.0.1", "link-local": "169.254.169.254", "a metadata service at a unique local address": "fd00:ec2::254",
	"a metadata service in the shared space": "100.100.100.200", "unspecified": "0.0.0.0", "multicast": "224.0.0.1",
	"the host's own": "93.184.215.7", "the listen address": "10.88.0.1", "another workspace's": "10.88.0.5", "NAT64 of loopback": "64:ff9b::7f00:1",
	"Azure's platform service": "168.63.129.16", "a cloud's metadata service over IPv6": "fd00:c1::a9fe:a9fe",
}

func TestGateway_OpensNoLoopbackMetadataHostOrWorkspaceAddressForAnInternalDestination(t *testing.T) {
	all := []string{inside + ":443", inside + ":8443", inside + ":80"}
	for name, addr := range neverInternal {
		t.Run(name, func(t *testing.T) {
			for _, on := range []bool{false, true} {
				c := newChecked(t, on, ok)
				c.names[inside] = []netip.Addr{netip.MustParseAddr(addr)}
				require.NoError(t, c.gw.SetTable(internalTable(all, all...)))
				for what, way := range c.ways() {
					assert.Equal(t, !on, way(inside), "%s, the check on: %v", what, on)
				}
			}
		})
	}
}

func TestGateway_OpensAnInternalDestinationToTheWorkspaceThatListsItAlone(t *testing.T) {
	c := newChecked(t, true, ok)
	c.names[inside] = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
	dir := socketDir(t)
	a, b := socketWorkspace(dir, wsA, inside), socketWorkspace(dir, wsB, inside)
	a.Internal = []string{inside + ":443"}
	require.NoError(t, c.gw.SetTable(socketTable(a, b)))
	assert.Equal(t, http.StatusOK, connectOn(t, a.Socket, inside+":443"), "a workspace known by its sockets reaches the one it lists")
	assert.Equal(t, http.StatusForbidden, connectOn(t, b.Socket, inside+":443"), "and another, whose hosts name it too, does not")
}

func TestGateway_ReachesAnInternalModelAPIFromTheLLMListenerAlone(t *testing.T) {
	for name, addr := range map[string]string{"private": "10.1.2.3", "the caller's public range": "34.118.230.1"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			u := &upstream{answer: jsonAnswer(`{}`)}
			f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
			f.names["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr(addr)}
			require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMAnthropic, egressapi.LLMLimits{})))

			resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Len(t, u.sent(), 1)
			direct, _, _ := f.send(connectTo("api.anthropic.com:443"))
			assert.Equal(t, http.StatusForbidden, direct.StatusCode, "the workspace's own connection is refused")
			assert.Len(t, f.dials(), 1)
		})
	}
	for name, addr := range neverInternal {
		t.Run(name, func(t *testing.T) {
			for _, on := range []bool{false, true} {
				f := newFixture(t)
				if !on {
					f.gw.SkipAddressCheck()
				}
				u := &upstream{answer: jsonAnswer(`{}`)}
				f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
				f.names["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr(addr)}
				require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMAnthropic, egressapi.LLMLimits{})))
				resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
				if on {
					assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
					assert.Empty(t, u.sent())
				} else {
					assert.Equal(t, http.StatusOK, resp.StatusCode, "control: the model API answers with the check off")
				}
			}
		})
	}
}

// A token provider is the gateway's own connection, which no workspace's internal list opens.
func TestDialer_RefusesATokenProviderAtAnInternalAddressAWorkspaceLists(t *testing.T) {
	c := newChecked(t, true, ok)
	c.names[inside] = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
	require.NoError(t, c.gw.SetTable(internalTable([]string{inside + ":443"}, inside)))
	_, err := gateway.TokenClient(c.dialer, x509.NewCertPool()).Get("https://" + inside + "/token")
	require.Error(t, err)
	assert.Empty(t, c.dials())
	_, err = gateway.LLMClient(c.dialer, x509.NewCertPool()).Get("https://" + inside + "/v1/messages")
	require.Error(t, err)
	assert.Len(t, c.dials(), 1, "control: the LLM listener's client dials it")
}

// An interface whose prefix length is a mistake closes its own address alone, and says so once.
func TestGateway_ReachesPublicAddressesWhereAnInterfacesNetworkIsTheWholeAddressSpace(t *testing.T) {
	c := newChecked(t, true, ok, func(conf *gateway.Config) {
		conf.HostAddrs = func() ([]netip.Prefix, error) { return []netip.Prefix{netip.PrefixFrom(hostAddr, 0)}, nil }
	})
	c.names[inside], c.names["host.example.net"] = []netip.Addr{publicAddr}, []netip.Addr{hostAddr}
	require.NoError(t, c.gw.SetTable(table(inside, "host.example.net")))
	way := c.ways()["CONNECT to 443"]
	assert.True(t, way(inside))
	assert.True(t, way(inside))
	assert.False(t, way("host.example.net"))
	warned := 0
	for _, l := range c.log.lines(t) {
		if l["msg"] == "egress host network" {
			warned++
			assert.Equal(t, "93.184.215.7/0", l["interface"])
		}
	}
	assert.Equal(t, 1, warned)
}
