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
		"the header and the body":           also("/x", "k=GH_TOKEN"),
		"the header twice":                  also("/x", "", "Authorization", "Bearer GH_TOKEN"),
		"the header twice, once without it": also("/x", "", "Authorization", "Basic eDp5"),
		"the path alone": func(t *testing.T) *http.Request {
			return newRequest(t, http.MethodGet, "https://api.github.com/GH_TOKEN", "")
		},
		"the query alone": func(t *testing.T) *http.Request {
			return newRequest(t, http.MethodGet, "https://api.github.com/x?t=GH_TOKEN", "")
		},
		"the body alone": func(t *testing.T) *http.Request {
			return newRequest(t, http.MethodPost, "https://api.github.com/x", "k=GH_TOKEN")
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

func TestGateway_RefusesThePlaceholderOfASecretWithAHeaderInATrailer(t *testing.T) {
	f, hits := secretFixture(t, []string{"api.github.com"}, bearer)
	// send writes a chunked request with an undeclared trailer, which no http.Client sends.
	send := func(header, trailer string) string {
		c, err := net.Dial("tcp", f.gatewayAddr())
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		_, err = io.WriteString(c, "POST http://api.github.com/x HTTP/1.1\r\nHost: api.github.com\r\n"+
			"Authorization: "+header+"\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nk\r\n0\r\nX-After: "+trailer+"\r\n\r\n")
		require.NoError(t, err)
		b, err := io.ReadAll(c)
		require.NoError(t, err)
		return string(b)
	}

	require.True(t, strings.HasPrefix(send("Bearer GH_TOKEN", "plain"), "HTTP/1.1 200 "), "control: a trailer without the placeholder")
	for what, header := range map[string]string{"beside the header": "Bearer GH_TOKEN", "alone": "Bearer other"} {
		answer := send(header, "GH_TOKEN")
		assert.True(t, strings.HasPrefix(answer, "HTTP/1.1 403 "), "%s: %q", what, answer)
	}
	assert.EqualValues(t, 1, hits.Load())
}

func TestGateway_ReadsTheBodyOfARequestToAHostOfASecretWithAHeader(t *testing.T) {
	tests := map[string]struct {
		body     string
		encoding string
		status   int
	}{
		"compressed":      {body: "k", encoding: "gzip", status: http.StatusUnsupportedMediaType},
		"above the bound": {body: strings.Repeat("x", 1<<20+1), encoding: "identity", status: http.StatusRequestEntityTooLarge},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f, hits := secretFixture(t, []string{"api.github.com"}, bearer)
			status, _, answer := do(t, f.client(), headed(t, "https://api.github.com/x", tt.body, "Content-Encoding", tt.encoding))
			assert.Equal(t, tt.status, status, answer)
			assert.Zero(t, hits.Load(), "a body the gateway cannot search is not forwarded")
		})
	}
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
