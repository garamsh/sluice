package gateway_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// These tests try to break what a product relies on when it closes each program in a box with a
// socket of its own (sluice ADR 0027): one box's hosts, secrets and keys are of no use to another, and
// a connection that is no box's is refused.

// twoBoxes are the boxes a and b, each bound to a secret of its own under a placeholder of its own.
// Both may reach api.github.com, where each secret goes; b alone binds an llm secret, claude.
func twoBoxes(t *testing.T) (a, b egressapi.Workspace, table egressapi.Table) {
	dir := socketDir(t)
	a, b = socketWorkspace(dir, wsA, "api.github.com"), socketWorkspace(dir, wsB, "api.github.com")
	refA, refB, llm := egressapi.SecretRef{Caller: "body", Name: "of-a"}, egressapi.SecretRef{Caller: "body", Name: "of-b"}, egressapi.SecretRef{Caller: "body", Name: "claude"}
	a.Bindings = []egressapi.Binding{{Placeholder: "PLACEHOLDER_a", Secret: refA}}
	b.Bindings = []egressapi.Binding{{Placeholder: "PLACEHOLDER_b", Secret: refB}, {Placeholder: llmPlaceholder, Secret: llm}}
	table = socketTable(a, b)
	table.Secrets = []egressapi.Secret{
		secret{Value: marker + "of-a"}.seal(refA, "api.github.com"),
		secret{Value: marker + "of-b"}.seal(refB, "api.github.com"),
		secret{Value: llmKey, Provider: egressapi.ProviderLLM, LLM: &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m-a"}}}.seal(llm, "api.anthropic.com"),
	}
	return a, b, table
}

func TestBoxes_AnothersPlaceholderIsWorthNothing(t *testing.T) {
	f := newFixture(t)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	f.serveEchoTLS(is, "api.github.com")
	a, b, table := twoBoxes(t)
	require.NoError(t, f.gw.SetTable(table))

	status, got, raw := do(t, proxyOn(a.Socket), newRequest(t, http.MethodGet, "http://api.github.com/user", "",
		"Authorization", "Bearer PLACEHOLDER_a", "X-Other", "PLACEHOLDER_b", "X-Workspace", wsB, "Proxy-Authorization", "Basic "+wsB))
	require.Equal(t, http.StatusOK, status, raw)
	assert.Equal(t, "Bearer "+marker+"of-a", got.Header.Get("Authorization"), "control: a's own placeholder is replaced in the same request")
	assert.Equal(t, "PLACEHOLDER_b", got.Header.Get("X-Other"), "b's goes on as the text it is, whoever the request says it is from")

	status, got, raw = do(t, proxyOn(b.Socket), newRequest(t, http.MethodGet, "http://api.github.com/user", "", "Authorization", "Bearer PLACEHOLDER_b"))
	require.Equal(t, http.StatusOK, status, raw)
	assert.Equal(t, "Bearer "+marker+"of-b", got.Header.Get("Authorization"), "control: on b's socket it is replaced")
}

func TestBoxes_AnothersLLMSecretIsNotThere(t *testing.T) {
	f := newFixture(t)
	u := &upstream{answer: jsonAnswer(`{"usage":{"input_tokens":1,"output_tokens":1}}`)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	a, b, table := twoBoxes(t)
	require.NoError(t, f.gw.SetTable(table))

	assert.Equal(t, http.StatusNotFound, llmOn(t, a.LLMSocket, "claude", "m-a").StatusCode, "a, with b's placeholder")
	assert.Empty(t, u.sent(), "nothing of a's reached the model API")
	assert.Equal(t, http.StatusOK, llmOn(t, b.LLMSocket, "claude", "m-a").StatusCode, "control: b")
}

func TestBoxes_NoSocketOfABoxServesTheControlAPI(t *testing.T) {
	f := newFixture(t)
	a, _, table := twoBoxes(t)
	require.NoError(t, f.gw.SetTable(table))
	for _, path := range []string{a.Socket, a.LLMSocket} {
		for _, target := range []string{egressapi.TablePath, egressapi.HealthPath, egressapi.KeysPath, egressapi.AuthorityPath(wsB), egressapi.RecordsPath + "?epoch=&after=0",
			"http://egress" + egressapi.HealthPath, "http://localhost" + egressapi.HealthPath} {
			for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
				resp, _, _ := sendOn(t, path, method+" "+target+" HTTP/1.1\r\nHost: egress\r\nContent-Length: 0\r\n\r\n")
				assert.GreaterOrEqual(t, resp.StatusCode, 400, "%s %s on %s", method, target, filepath.Base(path))
			}
		}
	}
	assert.Equal(t, 2, f.gw.Health().Workspaces, "the table is as it was")
}

// A brain holds the key of its model API itself, so the gateway must not open its TLS, also when
// another box has a secret for the same host.
func TestBoxes_ABoxThatBindsNoSecretIsATunnelWhereAnotherIsIntercepted(t *testing.T) {
	f := newFixture(t)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	f.serveEchoTLS(is, "api.github.com")
	a, _, table := twoBoxes(t)
	dir := filepath.Dir(a.Socket)
	brain := egressapi.Workspace{ID: "brain", Socket: filepath.Join(dir, "brain.proxy"), Hosts: []string{"api.github.com"}}
	table.Workspaces = append(table.Workspaces, brain)
	require.NoError(t, f.gw.SetTable(table))

	const key = marker + "the-brains-own-key"
	pools := map[string]*x509.CertPool{"the public roots": x509.NewCertPool(), "a's CA": x509.NewCertPool(), "b's CA": x509.NewCertPool()}
	pools["the public roots"].AddCert(is.cert)
	for name, id := range map[string]string{"a's CA": wsA, "b's CA": wsB} {
		pem, ok := f.gw.Authority(id)
		require.True(t, ok, name)
		require.True(t, pools[name].AppendCertsFromPEM(pem))
	}
	_, ok := f.gw.Authority("brain")
	assert.False(t, ok, "a box that binds no secret has no CA")
	for _, c := range []struct {
		socket, trusts string
		ok             bool
	}{
		{brain.Socket, "the public roots", true},
		{brain.Socket, "a's CA", false},
		{a.Socket, "a's CA", true},
		{a.Socket, "b's CA", false},
		{a.Socket, "the public roots", false},
	} {
		tr := unixTransport(c.socket)
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"})
		tr.TLSClientConfig = &tls.Config{RootCAs: pools[c.trusts]}
		resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: tr}).Do(newRequest(t, http.MethodGet, "https://api.github.com/", "", "X-Api-Key", key))
		if err == nil {
			_ = resp.Body.Close()
		}
		assert.Equal(t, c.ok, err == nil, "%s, trusting %s: %v", filepath.Base(c.socket), c.trusts, err)
		tr.CloseIdleConnections()
	}
	assert.NotContains(t, f.log.String(), key, "no line holds the brain's key")
}

// The containers of a Pod share its address. Where each has a socket of its own, the address is no
// workspace's, and who comes by the network shows no identity.
func TestBoxes_AConnectionFromAnAddressOfNoWorkspaceIsRefusedAtEveryListener(t *testing.T) {
	o := newOnline(t, true)
	o.to(publicAddr, 5432)
	a := socketWorkspace(socketDir(t), wsA, "ok.example.com:80", "ok.example.com:443", "ok.example.com")
	table := socketTable(a)
	table.Listen = netip.MustParseAddr("10.88.0.1")
	o.names["ok.example.com"] = []netip.Addr{publicAddr}
	source := egressapi.Workspace{ID: workspaceID, Source: machineAddr, Hosts: a.Hosts, Internet: true}
	table.Workspaces = append(table.Workspaces, source)
	require.NoError(t, o.gw.SetTable(table), "the tests' connections come from loopback, which is neither workspace's")

	ways := map[string]func() bool{
		"the proxy": func() bool {
			return o.answered(o.gatewayAddr(), connectTo("ok.example.com:443"), get("ok.example.com"))
		},
		"transparent HTTP": func() bool { return o.answered(o.addr(httpPort), get("ok.example.com")) },
		"transparent TLS":  func() bool { return o.answeredTLS("ok.example.com") },
		"transparent TCP":  func() bool { return o.answered(o.addr(tcpPort), get("x")) },
	}
	for name, answered := range ways {
		assert.False(t, answered(), name)
	}
	assert.Equal(t, http.StatusForbidden, o.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a").StatusCode, "the LLM listener")
	assert.Empty(t, o.dials(), "and the gateway connected nowhere for them")
	assert.Equal(t, http.StatusOK, connectOn(t, a.Socket, "ok.example.com:443"), "the box goes on by its socket")

	table.Workspaces[1].Source = loopback
	require.NoError(t, o.gw.SetTable(table))
	for name, answered := range ways {
		assert.True(t, answered(), "control: %s, once the address is a workspace's", name)
	}
}

func TestBoxes_ABoxThatIsTakenOutLosesItsDoorAndItsConnections(t *testing.T) {
	f := newFixture(t)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	dir := socketDir(t)
	a, b := socketWorkspace(dir, wsA, "api.github.com"), socketWorkspace(dir, wsB, "api.github.com")
	require.NoError(t, f.gw.SetTable(socketTable(a, b)))
	_, ofA, _ := sendOn(t, a.Socket, connectTo("api.github.com:443"))
	_, ofB, fromB := sendOn(t, b.Socket, connectTo("api.github.com:443"))
	// A connection that asked for nothing yet when its box is taken out.
	waiting, err := net.Dial("unix", a.Socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = waiting.Close() })

	require.NoError(t, f.gw.SetTable(socketTable(b)))
	_, err = net.Dial("unix", a.Socket)
	assert.Error(t, err, "a new connection")
	_, err = ofA.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "an open one is ended")
	require.NoError(t, waiting.SetDeadline(time.Now().Add(10*time.Second)))
	_, _ = io.WriteString(waiting, connectTo("api.github.com:443"))
	answer, _ := io.ReadAll(waiting)
	assert.NotContains(t, string(answer), " 200 ", "one that asks only now")

	_, err = io.WriteString(ofB, "ping")
	require.NoError(t, err)
	got := make([]byte, 4)
	_, err = io.ReadFull(fromB, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got), "control: b's goes on")
}
