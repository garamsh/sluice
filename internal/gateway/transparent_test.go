package gateway_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

// The ports the tests configure the transparent listeners on.
const (
	httpPort uint16 = 8080
	tlsPort  uint16 = 8443
)

// transparent is a fixture whose gateway has both transparent listeners, and the listeners it
// opened for them, by the port it was asked for.
type transparent struct {
	*fixture
	mu     sync.Mutex
	opened map[uint16][]netip.AddrPort
	ls     map[uint16]net.Listener
}

// newTransparent returns a transparent fixture; each of with changes the gateway's Config first.
func newTransparent(t *testing.T, with ...func(*gateway.Config)) *transparent {
	tr := &transparent{opened: map[uint16][]netip.AddrPort{}, ls: map[uint16]net.Listener{}}
	tr.fixture = newFixtureIn(t, t.TempDir(), func(c *gateway.Config) {
		c.HTTPPort, c.TLSPort = httpPort, tlsPort
		c.ListenTransparent = func(addr netip.Addr, port uint16) (net.Listener, error) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				tr.mu.Lock()
				tr.opened[port] = append(tr.opened[port], netip.AddrPortFrom(addr, port))
				tr.ls[port] = l
				tr.mu.Unlock()
			}
			return l, err
		}
		for _, w := range with {
			w(c)
		}
	})
	return tr
}

// addr is the address of the listener the gateway opened last for port.
func (tr *transparent) addr(port uint16) string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	require.NotNil(tr.t, tr.ls[port], "the gateway opened no listener for port %d", port)
	return tr.ls[port].Addr().String()
}

// client returns an HTTP client with no proxy whose connections to port 80 reach the transparent
// HTTP listener and to port 443 the transparent TLS listener, as a host's firewall sends them, and
// that trusts roots.
func (tr *transparent) client(roots *x509.CertPool) *http.Client {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		to := tr.addr(httpPort)
		if strings.HasSuffix(addr, ":443") {
			to = tr.addr(tlsPort)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}}
}

// caPool is the pool of the workspace's CA alone.
func (tr *transparent) caPool() *x509.CertPool {
	pem, ok := tr.gw.Authority(workspaceID)
	require.True(tr.t, ok, "the gateway holds no CA for the workspace")
	pool := x509.NewCertPool()
	require.True(tr.t, pool.AppendCertsFromPEM(pem))
	return pool
}

func TestGateway_OpensTheTransparentListenersAtTheTablesAddressOnlyWhenConfigured(t *testing.T) {
	tr := newTransparent(t)
	require.NoError(t, tr.gw.SetTable(table("plain.example.net:80")))
	at := netip.MustParseAddr("10.88.0.1")
	assert.Equal(t, map[uint16][]netip.AddrPort{httpPort: {netip.AddrPortFrom(at, httpPort)}, tlsPort: {netip.AddrPortFrom(at, tlsPort)}}, tr.opened)

	f := newFixture(t)
	require.NoError(t, f.gw.SetTable(table("plain.example.net:80")), "a gateway configured with no transparent port opens none")
}

func TestGateway_CarriesTransparentHTTPToTheHostItsHostHeaderNames(t *testing.T) {
	tr := newTransparent(t)
	tr.names["plain.example.net"] = []netip.Addr{publicAddr2}
	hits := tr.serveEchoPlain()
	require.NoError(t, tr.gw.SetTable(table("plain.example.net:80")))
	cl := tr.client(nil)

	status, got, _ := do(t, cl, newRequest(t, http.MethodGet, "http://plain.example.net/x?q=1", "", "X-Seen", "plain"))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "/x?q=1", got.URI, "the request goes on in origin form, its path and query as they were")
	assert.Equal(t, "plain.example.net", got.Host)
	assert.Equal(t, "plain", got.Header.Get("X-Seen"))
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr2, 80)}, tr.dials(), "the gateway dials the address it resolved and checked for the Host")
	line := tr.waitLine("egress request")
	assert.Equal(t, workspaceID, line["workspace"])
	assert.Equal(t, "plain.example.net", line["host"])
	assert.EqualValues(t, 80, line["port"])

	status, _, answer := do(t, cl, newRequest(t, http.MethodGet, "http://evil.example.com/x", ""))
	assert.Equal(t, http.StatusForbidden, status, "a Host the workspace may not reach is refused")
	assert.Contains(t, answer, "not one of the workspace's hosts")
	assert.EqualValues(t, 1, hits.Load(), "and nothing reaches a destination")
}

func TestGateway_RefusesTransparentHTTPWhoseHostIsMissingOrNamesAnotherPort(t *testing.T) {
	tr := newTransparent(t)
	tr.names["plain.example.net"] = []netip.Addr{publicAddr2}
	require.NoError(t, tr.gw.SetTable(table("plain.example.net:80", "plain.example.net:8080")))

	for name, raw := range map[string]string{
		"another port":  "GET /x HTTP/1.1\r\nHost: plain.example.net:8080\r\n\r\n",
		"no host":       "GET /x HTTP/1.1\r\nHost:\r\n\r\n",
		"absolute form": "GET http://plain.example.net/x HTTP/1.1\r\nHost: plain.example.net\r\n\r\n",
		"a CONNECT":     connectTo("plain.example.net:80"),
	} {
		c, err := net.Dial("tcp", tr.addr(httpPort))
		require.NoError(t, err)
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		_, err = io.WriteString(c, raw)
		require.NoError(t, err)
		b, err := io.ReadAll(c)
		require.NoError(t, err)
		_ = c.Close()
		assert.True(t, strings.HasPrefix(string(b), "HTTP/1.1 400 "), "%s: %q", name, b)
	}
	assert.Empty(t, tr.dials(), "nothing is dialed")
}

func TestGateway_PutsABoundSecretInTransparentHTTPOverVerifiedTLS(t *testing.T) {
	tr := newTransparent(t)
	is := newIssuer(t)
	tr.roots.AddCert(is.cert)
	tr.names["api.github.com"] = []netip.Addr{publicAddr}
	hits := tr.serveEchoTLS(is, "api.github.com")
	require.NoError(t, tr.gw.SetTable(secretTable([]string{"api.github.com"}, secret{Value: value})))

	status, got, _ := do(t, tr.client(nil), newRequest(t, http.MethodGet, "http://api.github.com/x", "", "Authorization", "Bearer GH_TOKEN"))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "Bearer "+value, got.Header.Get("Authorization"), "the secret is put in, over TLS to the host")
	assert.EqualValues(t, 1, hits.Load())
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr, 443)}, tr.dials(), "as the proxy sends http://api.github.com/")
	assert.NotContains(t, tr.log.String(), marker)
}

func TestGateway_CarriesTransparentTLSToTheHostItsServerNameNamesUnread(t *testing.T) {
	tr := newTransparent(t)
	is := newIssuer(t)
	tr.names["plain.example.org"] = []netip.Addr{publicAddr}
	tr.serveTLS(is, "plain.example.org")
	require.NoError(t, tr.gw.SetTable(table("*.example.org")))
	roots := x509.NewCertPool()
	roots.AddCert(is.cert)

	cl := tr.client(roots)
	resp, err := cl.Get("https://plain.example.org/x")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "plain.example.org/x HTTP/2.0", body(t, resp), "the destination's own TLS reached the workspace, HTTP/2 and all")
	assert.Equal(t, "test root", resp.TLS.PeerCertificates[0].Issuer.CommonName, "the gateway opened nothing")
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr, 443)}, tr.dials())

	require.NoError(t, resp.Body.Close())
	cl.CloseIdleConnections() // the tunnel is recorded when it ends
	line := tr.waitLine("egress tunnel")
	assert.Equal(t, "carried", line["outcome"])
	assert.Equal(t, "plain.example.org", line["host"])
	assert.Equal(t, "TLS", line["method"])
}

func TestGateway_ClosesTransparentTLSToAServerNameTheWorkspaceMayNotReach(t *testing.T) {
	tr := newTransparent(t)
	tr.names["evil.example.com"] = []netip.Addr{publicAddr}
	require.NoError(t, tr.gw.SetTable(table("*.example.org")))

	for name, server := range map[string]string{"another name": "evil.example.com", "no name": ""} {
		c, err := net.Dial("tcp", tr.addr(tlsPort))
		require.NoError(t, err)
		tc := tls.Client(c, &tls.Config{ServerName: server, InsecureSkipVerify: true}) //nolint:gosec // the handshake is meant to fail
		require.NoError(t, tc.SetDeadline(time.Now().Add(10*time.Second)))
		assert.Error(t, tc.Handshake(), name)
		_ = tc.Close()
	}
	assert.Empty(t, tr.dials(), "nothing is dialed")
	line := tr.waitLine("egress refused")
	assert.Equal(t, "refused", line["outcome"])
	assert.Contains(t, []any{"the destination is not one of the workspace's hosts", "the TLS ClientHello names no server"}, line["reason"])
}

func TestGateway_InterceptsTransparentTLSToAHostABoundSecretGoesTo(t *testing.T) {
	tr := newTransparent(t)
	is := newIssuer(t)
	tr.roots.AddCert(is.cert)
	tr.names["api.github.com"] = []netip.Addr{publicAddr}
	hits := tr.serveEchoTLS(is, "api.github.com")
	require.NoError(t, tr.gw.SetTable(secretTable([]string{"api.github.com"}, secret{Value: value})))

	status, got, _ := do(t, tr.client(tr.caPool()), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "Bearer GH_TOKEN"))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "Bearer "+value, got.Header.Get("Authorization"), "the gateway opened the workspace's TLS with its CA and put the secret in")
	assert.EqualValues(t, 1, hits.Load())
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr, 443)}, tr.dials())
	assert.NotContains(t, tr.log.String(), marker)
}
