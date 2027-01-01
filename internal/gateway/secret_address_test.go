package gateway_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
)

// The tests of a secret whose host is an address, and of the addresses of the gateway's own host
// that a table opens (sluice ADR 0037).

// node is a port on an address of the gateway's own host.
var node = netip.AddrPortFrom(hostAddr, 7443)

// serveNamed starts an echo destination over TLS whose certificate the issuer signs for the names
// and addresses given and no other, and points the fixture's dialer at it. The gateway takes the
// issuer only where the test has it take it.
func (f *fixture) serveNamed(is issuer, names []string, addrs ...netip.Addr) *atomic.Int32 {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "destination"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, a := range addrs {
		tmpl.IPAddresses = append(tmpl.IPAddresses, a.AsSlice())
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, is.cert, &key.PublicKey, is.key)
	require.NoError(f.t, err)
	hits := &atomic.Int32{}
	srv := httptest.NewUnstartedServer(echoHandler(hits))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	f.t.Cleanup(srv.Close)
	f.mu.Lock()
	f.target = srv.Listener.Addr().String()
	f.mu.Unlock()
	return hits
}

// addressTable is a table whose workspace's hosts and secret github are at alone.
func addressTable(at netip.AddrPort) egressapi.Table {
	t := boundTable([]string{at.String()})
	t.Secrets = []egressapi.Secret{secret{Value: value}.seal(github, at.String())}
	return t
}

// serviceTable is addressTable(at) for an address of the gateway's own host: the workspace lists it
// as internal, and the table as a service of the host's.
func serviceTable(at netip.AddrPort) egressapi.Table {
	t := addressTable(at)
	t.Workspaces[0].Internal = []string{at.String()}
	t.HostServices = []string{at.String()}
	return t
}

// redirected is a transparent fixture with a TCP listener too, whose connections were going to dst.
func redirected(t *testing.T, dst netip.AddrPort) *transparent {
	return newTransparent(t, func(c *gateway.Config) {
		c.TCPPort = tcpPort
		c.OriginalDst = func(net.Conn) (netip.AddrPort, error) { return dst, nil }
	})
}

// through returns a client with no proxy whose connections reach the transparent listener for port.
func (tr *transparent) through(port uint16) *http.Client {
	cl := tr.client(tr.caPool())
	transport := cl.Transport.(*http.Transport)
	transport.ForceAttemptHTTP2 = false
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, tr.addr(port))
	}
	return cl
}

// sendsTheSecret has cl ask url with the placeholder and checks that the destination got the value.
func sendsTheSecret(t *testing.T, f *fixture, cl *http.Client, url string, at netip.AddrPort) {
	t.Helper()
	status, got, answer := do(t, cl, newRequest(t, http.MethodGet, url, "", "Authorization", "Bearer GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, answer)
	assert.Equal(t, "Bearer "+value, got.Header.Get("Authorization"), url)
	dials := f.dials()
	require.NotEmpty(t, dials)
	assert.Equal(t, at, dials[len(dials)-1])
	assert.NotContains(t, f.log.String(), marker)
}

func TestGateway_PutsASecretInARequestToItsAddressByEveryWay(t *testing.T) {
	for name, at := range map[string]netip.AddrPort{
		"a public address":       netip.AddrPortFrom(publicAddr, 7443),
		"a public IPv6 address":  netip.AddrPortFrom(publicAddr6, 7443),
		"a port of the host's":   node,
		"the host's own, on 443": netip.AddrPortFrom(hostAddr, 443),
	} {
		t.Run(name, func(t *testing.T) {
			tr := redirected(t, at)
			is := newIssuer(t)
			tr.roots.AddCert(is.cert)
			tr.serveNamed(is, nil, at.Addr())
			tb := addressTable(at)
			if at.Addr() == hostAddr {
				tb = serviceTable(at)
			}
			require.NoError(t, tr.gw.SetTable(tb))
			url := "https://" + at.String() + "/x"

			sendsTheSecret(t, tr.fixture, tr.fixture.client(), url, at) // CONNECT
			sendsTheSecret(t, tr.fixture, tr.proxyClient(), "http://"+at.String()+"/x", at)
			// A client sends no server name to an address.
			if at.Port() == 443 {
				sendsTheSecret(t, tr.fixture, tr.through(tlsPort), url, at)
			} else {
				sendsTheSecret(t, tr.fixture, tr.through(tcpPort), url, at)
			}
		})
	}
}

func TestGateway_VerifiesTheDestinationsCertificateForTheAddress(t *testing.T) {
	trusted, untrusted := newIssuer(t), newIssuer(t)
	at := netip.AddrPortFrom(publicAddr, 7443)
	for name, tt := range map[string]struct {
		issuer issuer
		names  []string
		addrs  []netip.Addr
	}{
		"a certificate for another address":            {trusted, nil, []netip.Addr{publicAddr2}},
		"a certificate that names it as a name alone":  {trusted, []string{publicAddr.String()}, nil},
		"a certificate for a name alone":               {trusted, []string{"api.github.com"}, nil},
		"a certificate of an issuer that is not taken": {untrusted, nil, []netip.Addr{publicAddr}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.roots.AddCert(trusted.cert)
			f.serveNamed(trusted, nil, publicAddr)
			require.NoError(t, f.gw.SetTable(addressTable(at)))
			resp, _, _ := f.send(connectTo(at.String()))
			require.Equal(t, http.StatusOK, resp.StatusCode, "control")

			hits := f.serveNamed(tt.issuer, tt.names, tt.addrs...)
			resp, _, _ = f.send(connectTo(at.String()))
			assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
			assert.Contains(t, body(t, resp), "did not verify")
			assert.Zero(t, hits.Load())
		})
	}
}

func TestGateway_PutsNoSecretOfANameInARequestToAnAddressNorOfAnAddressInOneToAName(t *testing.T) {
	const name = "api.github.com"
	at := netip.AddrPortFrom(publicAddr, 443)
	byName, byAddr := egressapi.SecretRef{Caller: "alice", Name: "by-name"}, egressapi.SecretRef{Caller: "alice", Name: "by-address"}
	f := newFixture(t)
	f.names[name] = []netip.Addr{publicAddr} // the name leads to the address
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.serveNamed(is, []string{name}, publicAddr)
	tb := table(name, at.String())
	tb.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "NAME_TOKEN", Secret: byName}, {Placeholder: "ADDR_TOKEN", Secret: byAddr}}
	tb.Secrets = []egressapi.Secret{
		secret{Value: marker + "name"}.seal(byName, name),
		secret{Value: marker + "addr"}.seal(byAddr, at.String()),
	}
	require.NoError(t, f.gw.SetTable(tb))

	for url, tt := range map[string]struct{ placeholder, value string }{
		"https://" + name + "/x":        {"ADDR_TOKEN", marker + "addr"},
		"https://" + at.String() + "/x": {"NAME_TOKEN", marker + "name"},
	} {
		status, got, answer := do(t, f.client(), newRequest(t, http.MethodGet, url, "", "Authorization", tt.placeholder))
		assert.NotContains(t, got.Header.Get("Authorization"), tt.value, "%s: %d %s", url, status, answer)
	}
	for url, tt := range map[string]struct{ placeholder, value string }{
		"https://" + name + "/x":        {"NAME_TOKEN", marker + "name"},
		"https://" + at.String() + "/x": {"ADDR_TOKEN", marker + "addr"},
	} {
		status, got, answer := do(t, f.client(), newRequest(t, http.MethodGet, url, "", "Authorization", tt.placeholder))
		require.Equal(t, http.StatusOK, status, "control: %s", answer)
		assert.Equal(t, tt.value, got.Header.Get("Authorization"), "control: %s", url)
	}
}

// opens returns the ways to host and port that answer. A connection made to the host's own address
// is one of them only where host is that address: it names no host but the address.
func (o *online) opens(host string, port uint16) []string {
	to := net.JoinHostPort(host, strconv.Itoa(int(port)))
	ways := map[string]func() bool{
		"CONNECT": func() bool { return o.answered(o.gatewayAddr(), connectTo(to), get("x")) },
		"an http:// URL": func() bool {
			return o.answered(o.gatewayAddr(), "GET http://"+to+"/ HTTP/1.1\r\nHost: "+to+"\r\n\r\n")
		},
	}
	if host == hostAddr.String() {
		ways["transparent TCP"] = func() bool { o.to(hostAddr, port); return o.answered(o.addr(tcpPort), get("x")) }
	}
	var out []string
	for what, way := range ways {
		if way() {
			out = append(out, what)
		}
	}
	return out
}

func TestGateway_OpensAnAddressOfItsHostOnlyWhereTheTableAndTheWorkspaceNameIt(t *testing.T) {
	const name = "node.example.net"
	at, other := node.String(), netip.AddrPortFrom(hostAddr, 8443).String()
	byName := name + ":7443"
	with := func(services []string, internet bool, internal []string, hosts ...string) egressapi.Table {
		tb := table(hosts...)
		tb.Workspaces[0].Internal, tb.Workspaces[0].Internet, tb.HostServices = internal, internet, services
		return tb
	}
	listed := []string{at}
	for what, tt := range map[string]struct {
		table egressapi.Table
		host  string
		port  uint16
		want  bool
	}{
		"all name it":                      {with(listed, false, listed, at), hostAddr.String(), 7443, true},
		"all name it, on the internet too": {with(listed, true, listed, at), hostAddr.String(), 7443, true},
		"the table names none":             {with(nil, false, listed, at), hostAddr.String(), 7443, false},
		"the table names another port":     {with([]string{other}, false, listed, at), hostAddr.String(), 7443, false},
		"the hosts alone name it":          {with(listed, false, nil, at), hostAddr.String(), 7443, false},
		"the workspace is on the internet": {with(listed, true, nil), hostAddr.String(), 7443, false},
		"another port":                     {with(listed, false, []string{at, other}, at, other), hostAddr.String(), 8443, false},
		"by a name that leads there":       {with(listed, false, []string{byName}, byName), name, 7443, false},
		"by a name, the address named too": {with(listed, false, []string{byName, at}, byName, at), name, 7443, false},
		"by a name on the internet":        {with(listed, true, listed, at), name, 7443, false},
		"internal names the name alone":    {with(listed, false, []string{byName}, byName, at), hostAddr.String(), 7443, false},
	} {
		t.Run(what, func(t *testing.T) {
			o := newOnline(t, true)
			o.names[name] = []netip.Addr{hostAddr}
			require.NoError(t, o.gw.SetTable(tt.table))
			got := o.opens(tt.host, tt.port)
			if tt.want {
				assert.Len(t, got, 3, "%v", got)
			} else {
				assert.Empty(t, got)
				assert.Empty(t, o.dials())
			}
		})
	}
}

func TestGateway_RefusesATableThatOpensAnAddressThatMayNeverBeOne(t *testing.T) {
	for what, at := range map[string]string{
		"loopback": "127.0.0.1:7443", "IPv6 loopback": "[::1]:7443", "unspecified": "0.0.0.0:7443",
		"link-local": "169.254.1.1:7443", "the metadata service": "169.254.169.254:80", "IPv6 link-local": "[fe80::1]:7443",
		"Azure's platform service": "168.63.129.16:80", "multicast": "224.0.0.1:7443", "the listen address": "10.88.0.1:7443",
		"no port": "93.184.215.7", "a name": "node.example.net:7443",
	} {
		t.Run(what, func(t *testing.T) {
			f := newFixture(t)
			require.NoError(t, f.gw.SetTable(table("plain.example.net")))
			tb := table("plain.example.net")
			tb.HostServices = []string{at}
			assert.ErrorIs(t, f.gw.SetTable(tb), gateway.ErrInvalid)
		})
	}
}

func TestGateway_EndsTheConnectionsToAHostServiceTheTableTakesOut(t *testing.T) {
	// The workspace binds no secret, so the connection is a tunnel, which stays open.
	opening := func() egressapi.Table {
		tb := table(node.String())
		tb.Workspaces[0].Internal = []string{node.String()}
		tb.HostServices = []string{node.String()}
		return tb
	}
	for what, without := range map[string]func(*egressapi.Table){
		"out of the table's services": func(t *egressapi.Table) { t.HostServices = nil },
		"out of internal":             func(t *egressapi.Table) { t.Workspaces[0].Internal = nil },
	} {
		t.Run(what, func(t *testing.T) {
			f := newFixture(t)
			require.NoError(t, f.gw.SetTable(opening()))
			carries := f.tunnelled(node.String())
			require.NoError(t, f.gw.SetTable(opening()))
			require.True(t, carries(), "the same table ends nothing")
			carries = f.tunnelled(node.String())

			tb := opening()
			without(&tb)
			require.NoError(t, f.gw.SetTable(tb))
			assert.False(t, carries(), "the open connection ends")
			dialed := len(f.dials())
			resp, _, _ := f.send(connectTo(node.String()))
			assert.NotEqual(t, http.StatusOK, resp.StatusCode)
			assert.Len(t, f.dials(), dialed, "nothing is dialed again")
		})
	}
}

func TestHostAddrs_LeaveAConnectionToAHostServiceAndRefuseOneWhileTheyCannotBeRead(t *testing.T) {
	a := newAround(t, wasHere)
	plain := serviceTable(node)
	plain.Workspaces[0].Bindings, plain.Secrets = nil, nil
	require.NoError(t, a.gw.SetTable(plain))
	carries := a.tunnelled(node.String())
	a.become(nil, hostAddr.String()+"/32")
	assert.True(t, carries(), "the address is the host's, and the table opens it")
	resp, _, _ := a.send(connectTo(netip.AddrPortFrom(hostAddr, 8443).String()))
	assert.NotEqual(t, http.StatusOK, resp.StatusCode, "no other port of it")

	a.become(errors.New("nobody tells"))
	resp, _, _ = a.send(connectTo(node.String()))
	assert.NotEqual(t, http.StatusOK, resp.StatusCode)
}

func TestLimitedName_LeavesAHostServiceAtItsAddressAsTheTableOpensIt(t *testing.T) {
	l := newLimited(t, []netip.Addr{hostAddr}, 443)
	tb := serviceTable(node)
	tb.Workspaces[0].Bindings, tb.Secrets = nil, nil
	tb.Workspaces[0].Internet = true
	require.NoError(t, l.gw.SetTable(tb))
	assert.Len(t, l.opens(hostAddr.String(), 7443), 3, "the limit of a name's ports is on the internet alone")

	tb.Workspaces[0].Internal = nil
	require.NoError(t, l.gw.SetTable(tb))
	assert.Empty(t, l.opens(hostAddr.String(), 7443))
}

func TestGateway_PutsAnLLMKeyInARequestToAnAddress(t *testing.T) {
	at := netip.AddrPortFrom(publicAddr2, 443)
	f := newFixture(t)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	hits := f.serveNamed(is, nil, publicAddr2)
	tb := llmTable(egressapi.LLMAnthropic)
	tb.Workspaces[0].Hosts = []string{at.String()}
	tb.Secrets = []egressapi.Secret{secret{Value: llmKey, Provider: egressapi.ProviderLLM,
		LLM: &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m-a"}}}.seal(claude, at.String())}
	require.NoError(t, f.gw.SetTable(tb))

	resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
	_, err := io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.EqualValues(t, 1, hits.Load())
	assert.Equal(t, []netip.AddrPort{at}, f.dials())
}

func TestGateway_OpensTLSAtAnAddressTakenOnPort80(t *testing.T) {
	at := netip.AddrPortFrom(publicAddr, 443)
	plain := netip.AddrPortFrom(publicAddr, 80)
	for name, tt := range map[string]struct {
		internet bool
		hosts    []string
	}{
		"on the internet":                {true, []string{at.String()}},
		"off it":                         {false, []string{at.String()}},
		"with port 80 in hosts, as well": {false, []string{at.String(), plain.String()}},
	} {
		t.Run(name, func(t *testing.T) {
			tr := redirected(t, plain)
			is := newIssuer(t)
			tr.roots.AddCert(is.cert)
			tr.serveNamed(is, nil, publicAddr)
			tb := addressTable(at)
			tb.Workspaces[0].Hosts, tb.Workspaces[0].Internet = tt.hosts, tt.internet
			require.NoError(t, tr.gw.SetTable(tb))
			url := "http://" + publicAddr.String() + "/x"
			sendsTheSecret(t, tr.fixture, tr.client(nil), url, at)

			hits := tr.serveNamed(is, nil, publicAddr2) // a certificate for another address
			status, _, answer := do(t, tr.client(nil), newRequest(t, http.MethodGet, url, "", "Authorization", "Bearer GH_TOKEN"))
			assert.Equal(t, http.StatusBadGateway, status)
			assert.Contains(t, answer, "did not verify")
			assert.Zero(t, hits.Load())
		})
	}
}

// Where the gateway would open TLS for a request on port 80, its Host is the address the connection
// was going to, or the request is refused.
func TestGateway_RefusesAHostThatIsNotTheAddressTheConnectionWasGoingTo(t *testing.T) {
	secretAt, other := netip.AddrPortFrom(publicAddr, 443), netip.AddrPortFrom(publicAddr2, 443)
	for name, tt := range map[string]struct {
		internet bool
		dst      netip.Addr
		hosts    []string
		host     string
	}{
		"another address, on the internet":        {true, publicAddr, []string{secretAt.String()}, publicAddr2.String()},
		"another port of the address":             {true, publicAddr, []string{secretAt.String()}, publicAddr.String() + ":443"},
		"no Host":                                 {true, publicAddr, []string{secretAt.String()}, ""},
		"another address than the one hosts name": {false, publicAddr2, []string{secretAt.String(), other.String()}, publicAddr.String()},
		"a connection to an address not in hosts": {false, publicAddr2, []string{secretAt.String()}, publicAddr.String()},
	} {
		t.Run(name, func(t *testing.T) {
			// send sends one request on a connection that was going to dst on port 80.
			send := func(dst netip.Addr, host string) (int, int, []netip.AddrPort) {
				tr := redirected(t, netip.AddrPortFrom(dst, 80))
				is := newIssuer(t)
				tr.roots.AddCert(is.cert)
				hits := tr.serveNamed(is, nil, publicAddr, publicAddr2)
				tb := addressTable(secretAt)
				tb.Workspaces[0].Hosts, tb.Workspaces[0].Internet = tt.hosts, tt.internet
				if len(tt.hosts) > 1 {
					tb.Secrets = []egressapi.Secret{secret{Value: value}.seal(github, tt.hosts...)}
				}
				require.NoError(t, tr.gw.SetTable(tb))

				c := dialFrom(t, loopback, tr.addr(httpPort))
				request := "GET /x HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer GH_TOKEN\r\n\r\n"
				_, err := io.WriteString(c, request)
				require.NoError(t, err)
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				require.NoError(t, err)
				defer func() { _ = resp.Body.Close() }()
				return resp.StatusCode, int(hits.Load()), tr.dials()
			}

			status, hits, dials := send(tt.dst, tt.host)
			assert.Equal(t, http.StatusMisdirectedRequest, status)
			assert.Zero(t, hits)
			assert.Empty(t, dials)
			status, _, _ = send(publicAddr, publicAddr.String())
			assert.Equal(t, http.StatusOK, status, "control: Host is where the connection was going")
		})
	}
}

// The LLM listener and a token provider reach no host service, though the table lists the address.
func TestGateway_OpensNoHostServiceToTheLLMListenerNorATokenProvider(t *testing.T) {
	t.Run("the LLM listener", func(t *testing.T) {
		at := netip.AddrPortFrom(hostAddr, 443)
		f := newFixture(t)
		is := newIssuer(t)
		f.roots.AddCert(is.cert)
		hits := f.serveNamed(is, nil, hostAddr)
		tb := llmTable(egressapi.LLMAnthropic)
		tb.Workspaces[0].Hosts, tb.Workspaces[0].Internal = []string{at.String()}, []string{at.String()}
		tb.HostServices = []string{at.String()}
		tb.Secrets = []egressapi.Secret{secret{Value: llmKey, Provider: egressapi.ProviderLLM,
			LLM: &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m-a"}}}.seal(claude, at.String())}
		require.NoError(t, f.gw.SetTable(tb))

		resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
		assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
		assert.Zero(t, hits.Load())
		assert.Empty(t, f.dials())
		resp, _, _ = f.send(connectTo(at.String()))
		assert.Equal(t, http.StatusOK, resp.StatusCode, "control: the workspace itself reaches it")
	})
	t.Run("a token provider", func(t *testing.T) {
		at := netip.AddrPortFrom(hostAddr, 443)
		f, _ := secretFixture(t, []string{"api.github.com"}, secret{})
		e := &tokenEndpoint{oauth: true}
		f.serveTokens(e, hostAddr)
		tb := secretTable([]string{"api.github.com"}, secret{Value: marker + "refresh", Provider: egressapi.ProviderOAuthRefresh,
			OAuth: &egressapi.OAuthRefresh{TokenURL: "https://" + at.String() + "/token", ClientID: "client",
				ClientAuth: egressapi.ClientAuthPost, ClientSecret: marker + "clientsecret"}})
		tb.HostServices = []string{at.String()}
		tb.Workspaces[0].Hosts = append(tb.Workspaces[0].Hosts, at.String())
		tb.Workspaces[0].Internal = []string{at.String()}
		require.NoError(t, f.gw.SetTable(tb))

		status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "Bearer GH_TOKEN"))
		assert.Equal(t, http.StatusBadGateway, status)
		assert.Contains(t, answer, "addresses a workspace may not reach")
		assert.NotContains(t, f.dials(), at)
		assert.Zero(t, e.count())
	})
}
