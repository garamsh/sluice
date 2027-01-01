package gateway_test

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// bearer is a secret that goes in the Authorization header alone, after Bearer.
var bearer = secret{Value: value, Header: &egressapi.Header{Name: "Authorization", Scheme: "Bearer"}}

// headed returns a GET of api.github.com that carries the placeholder as bearer asks, with the
// further header fields, each added to those already there.
func headed(t *testing.T, target, body string, more ...string) *http.Request {
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	req := newRequest(t, method, target, body, "Authorization", "Bearer GH_TOKEN")
	for i := 0; i+1 < len(more); i += 2 {
		req.Header.Add(more[i], more[i+1])
	}
	return req
}

func TestGateway_PutsASecretWithAHeaderInThatHeader(t *testing.T) {
	t.Run("through a CONNECT, to a client that asks for HTTP/2", func(t *testing.T) {
		f, hits := secretFixture(t, []string{"api.github.com"}, bearer)
		resp, err := f.client().Do(headed(t, "https://api.github.com/x?q=1", "a body"))
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "HTTP/1.1", resp.Proto, "the gateway offers HTTP/1.1 alone, so one rule serves both")

		status, got, answer := do(t, f.client(), headed(t, "https://api.github.com/x?q=1", "a body"))
		require.Equal(t, http.StatusOK, status, answer)
		assert.Equal(t, []string{"Bearer " + value}, got.Header.Values("Authorization"))
		assert.Equal(t, "a body", got.Body)
		assert.EqualValues(t, 2, hits.Load())
	})
	t.Run("through the proxy, from an http URL", func(t *testing.T) {
		f, _ := secretFixture(t, []string{"api.github.com"}, bearer)
		status, got, answer := do(t, f.proxyClient(), headed(t, "http://api.github.com/x", ""))
		require.Equal(t, http.StatusOK, status, answer)
		assert.Equal(t, "Bearer "+value, got.Header.Get("Authorization"))

		status, _, answer = do(t, f.proxyClient(), headed(t, "http://api.github.com/GH_TOKEN", ""))
		assert.Equal(t, http.StatusForbidden, status, answer)
	})
	t.Run("over transparent TLS", func(t *testing.T) {
		tr := newTransparent(t)
		is := newIssuer(t)
		tr.roots.AddCert(is.cert)
		tr.names["api.github.com"] = []netip.Addr{publicAddr}
		hits := tr.serveEchoTLS(is, "api.github.com")
		require.NoError(t, tr.gw.SetTable(secretTable([]string{"api.github.com"}, bearer)))
		cl := tr.client(tr.caPool())

		status, got, answer := do(t, cl, headed(t, "https://api.github.com/x", ""))
		require.Equal(t, http.StatusOK, status, answer)
		assert.Equal(t, "Bearer "+value, got.Header.Get("Authorization"))

		status, _, answer = do(t, cl, headed(t, "https://api.github.com/x?t=GH_TOKEN", ""))
		assert.Equal(t, http.StatusForbidden, status, answer)
		assert.EqualValues(t, 1, hits.Load())
		assert.NotContains(t, tr.log.String(), marker)
	})
	t.Run("whatever the letter case of the header's name", func(t *testing.T) {
		f, _ := secretFixture(t, []string{"api.github.com"},
			secret{Value: value, Header: &egressapi.Header{Name: "x-API-key"}})
		req := newRequest(t, http.MethodGet, "https://api.github.com/x", "")
		req.Header["X-Api-KEY"] = []string{"GH_TOKEN"}
		status, got, answer := do(t, f.client(), req)
		require.Equal(t, http.StatusOK, status, answer)
		assert.Equal(t, []string{value}, got.Header.Values("X-Api-Key"), "with no scheme the value alone")
	})
}

func TestGateway_RefusesThePlaceholderOfASecretWithAHeaderAnywhereElse(t *testing.T) {
	const reason = "the request carries the placeholder of alice/github other than as the whole value of the header Authorization, sent once, after Bearer and one space"
	get := func(header ...string) func(*testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			return newRequest(t, http.MethodGet, "https://api.github.com/x", "", header...)
		}
	}
	also := func(target, body string, more ...string) func(*testing.T) *http.Request {
		return func(t *testing.T) *http.Request { return headed(t, "https://api.github.com"+target, body, more...) }
	}
	tests := map[string]func(*testing.T) *http.Request{
		"another header":                    get("X-Api-Key", "GH_TOKEN"),
		"another header after the scheme":   get("X-Api-Key", "Bearer GH_TOKEN"),
		"part of a longer value":            get("Authorization", "Bearer GH_TOKEN, more"),
		"a value with more after it":        get("Authorization", "Bearer GH_TOKENx"),
		"the placeholder twice in a value":  get("Authorization", "Bearer GH_TOKENGH_TOKEN"),
		"two spaces after the scheme":       get("Authorization", "Bearer  GH_TOKEN"),
		"another scheme":                    get("Authorization", "token GH_TOKEN"),
		"another letter case of the scheme": get("Authorization", "bearer GH_TOKEN"),
		"no scheme":                         get("Authorization", "GH_TOKEN"),
		"the header and another":            also("/x", "", "X-Copy", "GH_TOKEN"),
		"the header and the path":           also("/GH_TOKEN", ""),
		"the header and the query":          also("/x?t=GH_TOKEN", ""),
		"the header twice":                  also("/x", "", "Authorization", "Bearer GH_TOKEN"),
		"the header twice, once without it": also("/x", "", "Authorization", "Basic eDp5"),
		"the path alone": func(t *testing.T) *http.Request {
			return newRequest(t, http.MethodGet, "https://api.github.com/GH_TOKEN", "")
		},
		"the query alone": func(t *testing.T) *http.Request {
			return newRequest(t, http.MethodGet, "https://api.github.com/x?t=GH_TOKEN", "")
		},
		"the header twice under two letter cases": func(t *testing.T) *http.Request {
			r := headed(t, "https://api.github.com/x", "")
			r.Header["authorization"] = []string{"Bearer GH_TOKEN"}
			return r
		},
	}
	for name, request := range tests {
		t.Run(name, func(t *testing.T) {
			f, hits := secretFixture(t, []string{"api.github.com"}, bearer)
			cl := f.client()
			status, _, answer := do(t, cl, headed(t, "https://api.github.com/x", "k=v"))
			require.Equal(t, http.StatusOK, status, "control: the placeholder as the header's whole value: %s", answer)

			status, _, answer = do(t, cl, request(t))
			assert.Equal(t, http.StatusForbidden, status, answer)
			assert.Contains(t, answer, reason)
			assert.EqualValues(t, 1, hits.Load(), "the refused request is not forwarded")
		})
	}
}

// received is what a destination got of a request, its trailers with it, which an echo does not
// return.
type received struct {
	header, trailer http.Header
	body            string
}

// receive starts a destination over TLS for api.github.com that sends what it got of each request.
func (f *fixture) receive() <-chan received {
	is := newIssuer(f.t)
	f.roots.AddCert(is.cert)
	got := make(chan received, 8)
	f.serveTLSWith(is, "api.github.com", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- received{header: r.Header, trailer: r.Trailer, body: string(b)}
	}))
	return got
}

// bodied is secretTable with bearer as GH_TOKEN and, as BODY_TOKEN, a second secret of
// api.github.com that is put in the body.
func bodied() egressapi.Table {
	ref := egressapi.SecretRef{Caller: "alice", Name: "body"}
	t := secretTable([]string{"api.github.com"}, bearer)
	t.Workspaces[0].Bindings = append(t.Workspaces[0].Bindings, egressapi.Binding{Placeholder: "BODY_TOKEN", Secret: ref})
	t.Secrets = append(t.Secrets, secret{Value: marker + "body", Body: true, Anywhere: true}.seal(ref, "api.github.com"))
	return t
}

func TestGateway_ReadsNoBodyForASecretWithAHeader(t *testing.T) {
	large := strings.Repeat("x", 2<<20) + "GH_TOKEN"
	for name, tt := range map[string]struct{ body, encoding string }{
		"above the bound a read body has": {body: large, encoding: "identity"},
		"compressed":                      {body: "k=GH_TOKEN", encoding: "gzip"},
		"with the placeholder":            {body: "k=GH_TOKEN", encoding: "identity"},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := secretFixture(t, []string{"api.github.com"}, bearer)
			got := f.receive()
			status, _, answer := do2(t, f.client(), headed(t, "https://api.github.com/x", tt.body, "Content-Encoding", tt.encoding))
			require.Equal(t, http.StatusOK, status, answer)
			r := <-got
			assert.Equal(t, "Bearer "+value, r.header.Get("Authorization"), "the header's value alone is changed")
			assert.Equal(t, tt.encoding, r.header.Get("Content-Encoding"))
			assert.True(t, tt.body == r.body, "the body arrives as it was sent, with no value in it")
		})
	}
}

// do2 is do for a destination that does not answer with an echo.
func do2(t *testing.T, cl *http.Client, req *http.Request) (int, http.Header, string) {
	resp, err := cl.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header, string(b)
}

func TestGateway_StreamsTheBodyOfARequestOfASecretWithAHeader(t *testing.T) {
	f, _ := secretFixture(t, []string{"api.github.com"}, bearer)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	first := make(chan string, 1)
	f.serveTLSWith(is, "api.github.com", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b := make([]byte, len("first"))
		_, _ = io.ReadFull(r.Body, b)
		first <- string(b)
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	body, send := io.Pipe()
	req := headed(t, "https://api.github.com/x", "")
	req.Method, req.Body = http.MethodPost, body
	status := make(chan int, 1)
	cl := f.client()
	go func() {
		resp, err := cl.Do(req)
		if err != nil {
			status <- 0
			return
		}
		_ = resp.Body.Close()
		status <- resp.StatusCode
	}()

	_, err := io.WriteString(send, "first")
	require.NoError(t, err)
	select {
	case got := <-first:
		assert.Equal(t, "first", got)
	case <-time.After(5 * time.Second):
		t.Error("the destination got nothing of the body before the body ended")
	}
	require.NoError(t, send.Close())
	assert.Equal(t, http.StatusOK, <-status)
}

// A trailer comes after a body the gateway does not read, so it is not searched, and one that was
// not declared does not reach the destination. With a body read for another secret, the trailer is
// seen, and the placeholder in it refuses the request.
func TestGateway_PutsNoValueOfASecretWithAHeaderInATrailer(t *testing.T) {
	f, _ := secretFixture(t, []string{"api.github.com"}, bearer)
	got := f.receive()
	// send writes a chunked request with an undeclared trailer, which no http.Client sends.
	send := func(header, body string) string {
		c, err := net.Dial("tcp", f.gatewayAddr())
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		_, err = io.WriteString(c, "POST http://api.github.com/x HTTP/1.1\r\nHost: api.github.com\r\n"+
			"Authorization: "+header+"\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n"+body+"\r\n0\r\nX-After: GH_TOKEN\r\n\r\n")
		require.NoError(t, err)
		b, err := io.ReadAll(c)
		require.NoError(t, err)
		return string(b)
	}

	answer := send("Bearer GH_TOKEN", "k")
	require.True(t, strings.HasPrefix(answer, "HTTP/1.1 200 "), "%q", answer)
	r := <-got
	assert.Equal(t, "Bearer "+value, r.header.Get("Authorization"))
	assert.Empty(t, r.trailer, "a trailer that was not declared does not reach the destination")
	assert.Equal(t, "k", r.body)

	require.NoError(t, f.gw.SetTable(bodied()))
	for what, header := range map[string]string{"beside the header": "Bearer GH_TOKEN", "alone": "Bearer other"} {
		answer = send(header, "k")
		assert.True(t, strings.HasPrefix(answer, "HTTP/1.1 403 "), "%s: %q", what, answer)
	}
	assert.Empty(t, got, "no refused request is forwarded")
}

func TestGateway_RefusesThePlaceholderOfASecretWithAHeaderInABodyReadForAnother(t *testing.T) {
	f, hits := secretFixture(t, []string{"api.github.com"}, bearer)
	require.NoError(t, f.gw.SetTable(bodied()))
	cl := f.client()

	status, got, answer := do(t, cl, headed(t, "https://api.github.com/x", "k=BODY_TOKEN"))
	require.Equal(t, http.StatusOK, status, "control: a body without the placeholder: %s", answer)
	assert.Equal(t, "k="+marker+"body", got.Body)

	status, _, answer = do(t, cl, headed(t, "https://api.github.com/x", "k=BODY_TOKEN&l=GH_TOKEN"))
	assert.Equal(t, http.StatusForbidden, status, answer)
	assert.Contains(t, answer, "other than as the whole value of the header Authorization")
	assert.EqualValues(t, 1, hits.Load())
}

func TestGateway_ForwardsAWrappedPlaceholderOfASecretWithAHeaderAsItIs(t *testing.T) {
	f, _ := secretFixture(t, []string{"api.github.com"}, bearer)
	wrapped := "Basic " + base64.StdEncoding.EncodeToString([]byte("x:GH_TOKEN"))

	status, got, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", wrapped))

	require.Equal(t, http.StatusOK, status, answer)
	assert.Equal(t, wrapped, got.Header.Get("Authorization"), "no value is put in what is not the placeholder as it is")
}

func TestGateway_PutsASecretThatGoesAnywhereInAnyHeader(t *testing.T) {
	f, _ := secretFixture(t, []string{"api.github.com"}, secret{Value: value, Anywhere: true})
	status, got, answer := do(t, f.client(), headed(t, "https://api.github.com/x", "", "X-Copy", "a GH_TOKEN b"))
	require.Equal(t, http.StatusOK, status, answer)
	assert.Equal(t, "Bearer "+value, got.Header.Get("Authorization"))
	assert.Equal(t, "a "+value+" b", got.Header.Get("X-Copy"))
}

func TestGateway_LacksTheValueOfASecretWhoseTableNamesAnotherHeaderThanItsSeal(t *testing.T) {
	f, hits := secretFixture(t, []string{"api.github.com"}, bearer)
	status, _, answer := do(t, f.client(), headed(t, "https://api.github.com/x", ""))
	require.Equal(t, http.StatusOK, status, "control: the sealed header: %s", answer)

	// Each request is shaped as its table asks, so the seal is what stops it.
	for name, tt := range map[string]struct {
		header      *egressapi.Header
		name, value string
	}{
		"another name":   {&egressapi.Header{Name: "X-Api-Key", Scheme: "Bearer"}, "X-Api-Key", "Bearer GH_TOKEN"},
		"another scheme": {&egressapi.Header{Name: "Authorization", Scheme: "token"}, "Authorization", "token GH_TOKEN"},
		"no scheme":      {&egressapi.Header{Name: "Authorization"}, "Authorization", "GH_TOKEN"},
		"no header":      {nil, "Authorization", "Bearer GH_TOKEN"},
	} {
		table := secretTable([]string{"api.github.com"}, bearer)
		table.Secrets[0].Header = tt.header
		require.NoError(t, f.gw.SetTable(table), name)

		status, _, answer = do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", tt.name, tt.value))
		assert.Equal(t, http.StatusServiceUnavailable, status, "%s: %s", name, answer)
	}
	assert.EqualValues(t, 1, hits.Load())
}

func TestGateway_PutsAGitHubAppsTokenInTheHeaderItsSecretNames(t *testing.T) {
	e := &tokenEndpoint{}
	f, hits := secretFixture(t, []string{"api.github.com"}, secret{})
	key := f.serveTokens(e, publicAddr2)
	require.NoError(t, f.gw.SetTable(secretTable([]string{"api.github.com"}, secret{Value: key, Provider: egressapi.ProviderGitHubApp,
		GitHubApp: &egressapi.GitHubApp{AppID: 42, InstallationID: 77, API: "https://tokens.example.com"},
		Header:    &egressapi.Header{Name: "Authorization", Scheme: "Bearer"}})))
	cl := f.client()

	status, got, answer := do(t, cl, headed(t, "https://api.github.com/x", ""))
	require.Equal(t, http.StatusOK, status, answer)
	assert.Equal(t, []string{"Bearer " + marker + "token1"}, got.Header.Values("Authorization"), "the token, not the App's key")

	status, _, answer = do(t, cl, newRequest(t, http.MethodGet, "https://api.github.com/x", "", "X-Token", "GH_TOKEN"))
	assert.Equal(t, http.StatusForbidden, status, answer)
	assert.EqualValues(t, 1, hits.Load())
}
