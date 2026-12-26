package gateway_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/provider/brokertest"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// getOn sends a request that carries GH_TOKEN in Authorization to api.github.com on the proxy
// socket at path, requires it answered 200 and returns what upstream received.
func getOn(t *testing.T, path string) echoed {
	t.Helper()
	status, e, answer := do(t, proxyOn(path), newRequest(t, http.MethodGet, "http://api.github.com/x", "", "Authorization", "GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, answer)
	return e
}

// proofJWKs returns the proof_jwk of each request s was asked, in order.
func proofJWKs(s *brokertest.Server) []string {
	var out []string
	for _, r := range s.Requests() {
		out = append(out, r.GetProofJwk())
	}
	return out
}

// requirePublicJWK requires jwk to be the public JWK of a P-256 key, with crv, kty, x and y alone.
func requirePublicJWK(t *testing.T, jwk string) {
	t.Helper()
	var m map[string]string
	require.NoError(t, json.Unmarshal([]byte(jwk), &m), jwk)
	require.Len(t, m, 4, "crv, kty, x and y alone, no private d: %s", jwk)
	assert.Equal(t, "EC", m["kty"])
	assert.Equal(t, "P-256", m["crv"])
	x, err := base64.RawURLEncoding.DecodeString(m["x"])
	require.NoError(t, err)
	y, err := base64.RawURLEncoding.DecodeString(m["y"])
	require.NoError(t, err)
	_, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	require.NoError(t, err, "x and y are a point of P-256")
}

// keyRecorder makes P-256 proof keys and keeps each, so a test can look for them.
type keyRecorder struct {
	mu   sync.Mutex
	keys []*ecdsa.PrivateKey
}

func (r *keyRecorder) gen() (*ecdsa.PrivateKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err == nil {
		r.mu.Lock()
		r.keys = append(r.keys, k)
		r.mu.Unlock()
	}
	return k, err
}

// forms returns the forms a private key could be written in: its scalar raw, in hex and in base64
// with and without padding, as JWK's d is, and its PKCS #8 and SEC 1 DER, raw and in base64, as PEM
// holds them.
func (r *keyRecorder) forms(t *testing.T) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][]byte
	for _, k := range r.keys {
		d, err := k.Bytes()
		require.NoError(t, err)
		p8, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		sec1, err := x509.MarshalECPrivateKey(k)
		require.NoError(t, err)
		out = append(out, d, []byte(hex.EncodeToString(d)), []byte(base64.RawURLEncoding.EncodeToString(d)),
			[]byte(base64.StdEncoding.EncodeToString(d)), p8, sec1,
			// The base64 of the DERs' bytes that hold the scalar, within PEM's first line of 64.
			[]byte(base64.StdEncoding.EncodeToString(p8)[48:64]), []byte(base64.StdEncoding.EncodeToString(sec1)[12:52]))
	}
	return out
}

// recordSink keeps each record handed to the events sink, printed.
type recordSink struct {
	mu   sync.Mutex
	held []string
}

func (s *recordSink) Hold(r core.Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = append(s.held, fmt.Sprintf("%+v", r))
}

func TestGateway_SendsTheBrokerAPublicProofKeyOfEachWorkspacesOwn(t *testing.T) {
	s := &brokertest.Server{}
	_, a, b := socketBrokerFixture(t, s, t.TempDir(), nil)
	getOn(t, a.Socket)
	getOn(t, b.Socket)
	jwks := proofJWKs(s)
	require.Len(t, jwks, 2)
	for _, j := range jwks {
		requirePublicJWK(t, j)
	}
	assert.NotEqual(t, jwks[0], jwks[1], "a and b are bound to keys of their own")
}

func TestGateway_HoldsTheProofKeyInNoFileLogEventRecordOrAnswer(t *testing.T) {
	s := &brokertest.Server{}
	keys, sink, state := &keyRecorder{}, &recordSink{}, t.TempDir()
	f, a, b := socketBrokerFixture(t, s, state, []provider.BrokerOption{provider.WithProofKeys(keys.gen)},
		func(c *gateway.Config) { c.Ledger = core.NewLedger(core.NewEpoch(), sink) })
	getOn(t, a.Socket)
	getOn(t, b.Socket)
	f.waitLine("egress request")
	forms := keys.forms(t)
	require.Len(t, forms, 16, "the two keys the broker was asked with were made by the recorder")

	var places []string
	files := 0
	require.NoError(t, filepath.WalkDir(state, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		files++
		places = append(places, "file "+path+": "+string(raw))
		return err
	}))
	require.NotZero(t, files, "the state directory holds the gateway's files")
	places = append(places, "log: "+f.log.String())
	h := f.gw.ControlHandler()
	for _, path := range []string{egressapi.HealthPath, egressapi.KeysPath, egressapi.RecordsPath + "?after=0", egressapi.AuthorityPath(wsA), egressapi.AuthorityPath(wsB)} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		body, err := io.ReadAll(w.Body)
		require.NoError(t, err)
		places = append(places, "control API "+path+": "+string(body))
	}
	sink.mu.Lock()
	places = append(places, "events: "+strings.Join(sink.held, "\n"))
	sink.mu.Unlock()

	p8, err := x509.MarshalPKCS8PrivateKey(keys.keys[0])
	require.NoError(t, err)
	leaked := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}))
	assert.True(t, slices.ContainsFunc(forms, func(form []byte) bool { return strings.Contains(leaked, string(form)) }),
		"control: the forms find a key written as PEM")
	for _, p := range places {
		for i, form := range forms {
			assert.NotContains(t, p, string(form), "form %d of a proof key is in %.60s", i, p)
		}
	}
	assert.Contains(t, places[len(places)-4], `"records"`, "control: the records answer was read")
}

func TestGateway_DropsTheProofKeyOfAWorkspaceATableDrops(t *testing.T) {
	s := &brokertest.Server{}
	f, a, b := socketBrokerFixture(t, s, t.TempDir(), nil)
	getOn(t, a.Socket)
	getOn(t, b.Socket)
	tbl := socketTable(a, b)
	tbl.Secrets = []egressapi.Secret{{SecretRef: github, Hosts: []string{"api.github.com"}, Provider: egressapi.ProviderBroker, Connection: "github"}}
	only := tbl
	only.Workspaces = []egressapi.Workspace{b}
	require.NoError(t, f.gw.SetTable(only))
	require.NoError(t, f.gw.SetTable(tbl))

	getOn(t, b.Socket)
	require.Len(t, s.Requests(), 2, "control: b, which every table kept, keeps its token and key")
	getOn(t, a.Socket)
	reqs := s.Requests()
	require.Len(t, reqs, 3, "a's token went with the table that dropped it")
	assert.Equal(t, wsA, reqs[2].GetWorkspace().GetId())
	assert.NotEqual(t, reqs[0].GetProofJwk(), reqs[2].GetProofJwk(), "and its key with it")
}

func TestGateway_MakesNewProofKeysAfterARestart(t *testing.T) {
	s, state := &brokertest.Server{}, t.TempDir()
	f, a, _ := socketBrokerFixture(t, s, state, nil)
	getOn(t, a.Socket)
	require.NoError(t, f.gw.Close())

	_, a, _ = socketBrokerFixture(t, s, state, nil)
	getOn(t, a.Socket)
	reqs := s.Requests()
	require.Len(t, reqs, 2, "the gateway after the restart asks the broker again")
	assert.Equal(t, reqs[0].GetWorkspace().GetId(), reqs[1].GetWorkspace().GetId())
	requirePublicJWK(t, reqs[1].GetProofJwk())
	assert.NotEqual(t, reqs[0].GetProofJwk(), reqs[1].GetProofJwk(), "with a key it made after the restart")
}

func TestGateway_DropsTheProofKeyWhenTheSandboxChangesItsUIDOrGoes(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	get := func() {
		status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		require.Equal(t, http.StatusOK, status, answer)
	}
	get()
	require.NoError(t, f.gw.SetTable(brokerTable([]string{"api.github.com"}, "api.github.com")))
	get()
	require.Len(t, s.Requests(), 1, "control: the same Sandbox keeps its token and key")

	restored := brokerTable([]string{"api.github.com"}, "api.github.com")
	restored.Workspaces[0].Sandbox.UID = "uid-2"
	require.NoError(t, f.gw.SetTable(restored), "the workspace's VM restored from a snapshot into a new Sandbox")
	get()
	gone := brokerTable([]string{"api.github.com"}, "api.github.com")
	gone.Workspaces[0].Sandbox, gone.Workspaces[0].Principal = nil, ""
	require.NoError(t, f.gw.SetTable(gone), "the Sandbox ended")
	get()

	reqs := s.Requests()
	require.Len(t, reqs, 3)
	assert.Equal(t, "uid-2", reqs[1].GetWorkspace().GetSandbox().GetUid())
	assert.Nil(t, reqs[2].GetWorkspace().GetSandbox())
	assert.NotEqual(t, reqs[0].GetProofJwk(), reqs[1].GetProofJwk(), "the new uid gets a new key")
	assert.NotEqual(t, reqs[1].GetProofJwk(), reqs[2].GetProofJwk(), "and so does the workspace with no Sandbox")
	assert.NotEqual(t, reqs[0].GetProofJwk(), reqs[2].GetProofJwk())
}

// dpopAnswer answers as brokertest.Default, with the token bound to the request's proof key.
func dpopAnswer(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
	a := brokertest.Default(n)
	a.TokenType, a.Header.Scheme = "DPoP", "DPoP"
	return a, nil
}

// thumbprint returns the RFC 7638 thumbprint of an EC JWK's members.
func thumbprint(jwk map[string]any) string {
	sum := sha256.Sum256(fmt.Appendf(nil, `{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"]))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// verifyDPoP verifies proof as a destination does (RFC 9449 section 4.3): a JWT of type dpop+jwt,
// signed with ES256 by the key of its jwk, whose thumbprint is the one of boundJWK, the key the
// broker bound the token to. It returns the proof's claims.
func verifyDPoP(t *testing.T, proof, boundJWK string) map[string]any {
	t.Helper()
	parts := strings.Split(proof, ".")
	require.Len(t, parts, 3, proof)
	var header struct {
		Typ string         `json:"typ"`
		Alg string         `json:"alg"`
		JWK map[string]any `json:"jwk"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &header))
	assert.Equal(t, "dpop+jwt", header.Typ)
	assert.Equal(t, "ES256", header.Alg)
	assert.NotContains(t, header.JWK, "d", "the proof carries the public key alone")
	var bound map[string]any
	require.NoError(t, json.Unmarshal([]byte(boundJWK), &bound))
	require.Equal(t, thumbprint(bound), thumbprint(header.JWK), "the proof's key is the one the broker bound the token to")

	x, err := base64.RawURLEncoding.DecodeString(header.JWK["x"].(string))
	require.NoError(t, err)
	y, err := base64.RawURLEncoding.DecodeString(header.JWK["y"].(string))
	require.NoError(t, err)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	require.NoError(t, err)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	require.Len(t, sig, 64)
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	require.True(t, ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])), "the signature verifies")

	var claims map[string]any
	raw, err = base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

// ath returns the ath claim of a proof for token: the base64url of its SHA-256.
func ath(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestGateway_AddsADPoPProofToARequestWhoseTokenTheBrokerBound(t *testing.T) {
	s := &brokertest.Server{Answer: dpopAnswer}
	f, hits := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	before := time.Now().Unix()
	status, got, answer := do(t, f.client(), newRequest(t, http.MethodPost, "https://api.github.com/repos/x?page=2", "{}",
		"Authorization", "GH_TOKEN", "DPoP", "a proof the workspace made"))
	require.Equal(t, http.StatusOK, status, answer)
	require.EqualValues(t, 1, hits.Load())
	token := brokertest.Marker + "1"
	assert.Equal(t, "DPoP "+token, got.Header.Get("Authorization"), "the scheme the broker named")
	require.Len(t, got.Header.Values("DPoP"), 1, "the workspace's DPoP header is replaced, not kept beside")
	bound := s.Requests()[0].GetProofJwk()
	claims := verifyDPoP(t, got.Header.Get("DPoP"), bound)
	assert.Equal(t, http.MethodPost, claims["htm"])
	assert.Equal(t, "https://api.github.com/repos/x", claims["htu"], "the URI with no query")
	assert.Equal(t, ath(token), claims["ath"])
	assert.InDelta(t, before, claims["iat"], 5)
	assert.NotEmpty(t, claims["jti"])

	status, again, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, answer)
	second := verifyDPoP(t, again.Header.Get("DPoP"), bound)
	assert.Equal(t, http.MethodGet, second["htm"])
	assert.NotEqual(t, claims["jti"], second["jti"], "each request has a proof of its own")
	assert.Len(t, s.Requests(), 1, "with the token and key reused")
}

func TestGateway_ProvesAnHTTPURLsTokenForTheTLSItGoesOverFromASocket(t *testing.T) {
	s := &brokertest.Server{Answer: dpopAnswer}
	_, a, _ := socketBrokerFixture(t, s, t.TempDir(), nil)
	got := getOn(t, a.Socket)
	claims := verifyDPoP(t, got.Header.Get("DPoP"), s.Requests()[0].GetProofJwk())
	assert.Equal(t, "https://api.github.com/x", claims["htu"])
}

func TestGateway_AddsNoDPoPProofForATokenTheBrokerDidNotBind(t *testing.T) {
	for _, tokenType := range []string{"", "Bearer"} {
		t.Run("type "+tokenType, func(t *testing.T) {
			s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
				a := brokertest.Default(n)
				a.TokenType = tokenType
				return a, nil
			}}
			f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
			status, got, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
			require.Equal(t, http.StatusOK, status, answer)
			assert.Equal(t, "Bearer "+brokertest.Marker+"1", got.Header.Get("Authorization"), "control: the token was put in")
			assert.NotContains(t, got.Header, "Dpop")
		})
	}
}

func TestGateway_RefusesAnAnswerOfATokenTypeItDoesNotKnow(t *testing.T) {
	s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
		a := brokertest.Default(n)
		a.TokenType = "MAC"
		return a, nil
	}}
	f, hits := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
	assert.Equal(t, http.StatusBadGateway, status)
	assert.Contains(t, answer, "neither Bearer nor DPoP")
	assert.Zero(t, hits.Load(), "the request is never sent without the token")
}

func TestGateway_SendsNoProofWithARequestRefusedBeforeTheTokenGoesIn(t *testing.T) {
	s := &brokertest.Server{Answer: dpopAnswer}
	f, hits := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "X-Token", "GH_TOKEN", "DPoP", "mine"))
	assert.Equal(t, http.StatusForbidden, status, answer)
	assert.Zero(t, hits.Load(), "nothing of the request, its proof among it, is sent")
	assert.NotContains(t, answer, "eyJ", "nor does the refusal carry a JWT")

	status, got, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, answer)
	verifyDPoP(t, got.Header.Get("DPoP"), s.Requests()[0].GetProofJwk())
}

// nonceUpstream is a destination that wants a DPoP nonce: a request whose proof's nonce is not the
// one it wants is answered with status and that nonce, and use_dpop_nonce in its WWW-Authenticate
// for a 401; one that holds it is echoed with the next nonce it will want. Each request's proof
// claims and body are kept.
type nonceUpstream struct {
	t      *testing.T
	status int
	always bool // ask again whatever the proof holds

	mu     sync.Mutex
	nonce  int
	claims []map[string]any
	bodies []string
	bound  string
}

func (u *nonceUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	claims := verifyDPoP(u.t, r.Header.Get("DPoP"), u.bound)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.claims, u.bodies = append(u.claims, claims), append(u.bodies, string(b))
	if u.always || claims["nonce"] != fmt.Sprintf("n-%d", u.nonce) {
		w.Header().Set("DPoP-Nonce", fmt.Sprintf("n-%d", u.nonce))
		if u.status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"`)
		}
		w.WriteHeader(u.status)
		return
	}
	u.nonce++
	w.Header().Set("DPoP-Nonce", fmt.Sprintf("n-%d", u.nonce))
	_ = json.NewEncoder(w).Encode(echoed{URI: r.RequestURI, Header: r.Header, Body: string(b)})
}

func (u *nonceUpstream) seen() ([]map[string]any, []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]map[string]any(nil), u.claims...), append([]string(nil), u.bodies...)
}

// nonceFixture is brokerFixture with a broker that binds its tokens and a destination u, which
// learns the key the broker bound from s. Each of with changes its gateway's Config.
func nonceFixture(t *testing.T, u *nonceUpstream, with ...func(*gateway.Config)) (*fixture, *brokertest.Server) {
	u.t = t
	s := &brokertest.Server{Answer: func(n int, req *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
		u.mu.Lock()
		u.bound = req.GetProofJwk()
		u.mu.Unlock()
		return dpopAnswer(n, req)
	}}
	b, err := provider.NewBroker(brokertest.ServeUnix(t, s), "", "", discard)
	require.NoError(t, err)
	f, _ := brokerFixtureWith(t, b, with, []string{"api.github.com"}, "api.github.com")
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.serveTLSWith(is, "api.github.com", u)
	return f, s
}

func TestGateway_SendsARequestAgainOnceWithTheNonceItsDestinationAsksFor(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusBadRequest} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			u := &nonceUpstream{status: status, nonce: 1}
			f, _ := nonceFixture(t, u)
			st, got, answer := do(t, f.client(), newRequest(t, http.MethodPost, "https://api.github.com/x", `{"a":1}`, "Authorization", "GH_TOKEN"))
			require.Equal(t, http.StatusOK, st, "the workspace gets the answer to the request sent again: %s", answer)
			claims, bodies := u.seen()
			require.Len(t, claims, 2)
			assert.Nil(t, claims[0]["nonce"], "the first proof holds no nonce, none being known")
			assert.Equal(t, "n-1", claims[1]["nonce"], "the second holds the one the destination asked for")
			assert.NotEqual(t, claims[0]["jti"], claims[1]["jti"])
			assert.Equal(t, []string{`{"a":1}`, `{"a":1}`}, bodies, "the body is sent whole both times")
			assert.Equal(t, `{"a":1}`, got.Body)

			st, _, answer = do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/y", "", "Authorization", "GH_TOKEN"))
			require.Equal(t, http.StatusOK, st, answer)
			claims, _ = u.seen()
			require.Len(t, claims, 3, "the latest nonce of the origin is kept, so the next request is sent once")
			assert.Equal(t, "n-2", claims[2]["nonce"])
		})
	}
}

func TestGateway_SendsARequestAgainOnlyOnceAndOnlyForANonce(t *testing.T) {
	t.Run("a destination that asks again", func(t *testing.T) {
		u := &nonceUpstream{status: http.StatusUnauthorized, always: true}
		f, _ := nonceFixture(t, u)
		st, _, _ := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		assert.Equal(t, http.StatusUnauthorized, st, "the second answer reaches the workspace as it is")
		claims, _ := u.seen()
		assert.Len(t, claims, 2)
	})
	t.Run("a 401 that asks for no nonce", func(t *testing.T) {
		u := &nonceUpstream{status: http.StatusForbidden, nonce: 1}
		f, _ := nonceFixture(t, u)
		st, _, _ := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		assert.Equal(t, http.StatusForbidden, st)
		claims, _ := u.seen()
		assert.Len(t, claims, 1, "a refusal that is not a nonce's is not sent again")
	})
}

func TestGateway_RefusesARequestThatCarriesTwoBoundTokens(t *testing.T) {
	for name, secondBound := range map[string]bool{"two bound tokens": true, "control: one bound, one bearer": false} {
		t.Run(name, func(t *testing.T) {
			s := &brokertest.Server{Answer: func(n int, req *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
				a, _ := dpopAnswer(n, req)
				if req.GetConnection() == "gitlab" {
					a.Header.Name = "X-Second"
					if !secondBound {
						a.TokenType, a.Header.Scheme = "Bearer", "Bearer"
					}
				}
				return a, nil
			}}
			f, hits := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
			tbl := brokerTable([]string{"api.github.com"}, "api.github.com")
			gitlab := egressapi.SecretRef{Caller: "alice", Name: "gitlab"}
			tbl.Workspaces[0].Bindings = append(tbl.Workspaces[0].Bindings, egressapi.Binding{Placeholder: "GL_TOKEN", Secret: gitlab})
			tbl.Secrets = append(tbl.Secrets, egressapi.Secret{SecretRef: gitlab, Hosts: []string{"api.github.com"}, Provider: egressapi.ProviderBroker, Connection: "gitlab"})
			require.NoError(t, f.gw.SetTable(tbl))

			st, got, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN", "X-Second", "GL_TOKEN"))
			if !secondBound {
				require.Equal(t, http.StatusOK, st, answer)
				verifyDPoP(t, got.Header.Get("DPoP"), s.Requests()[0].GetProofJwk())
				return
			}
			assert.Equal(t, http.StatusBadGateway, st)
			assert.Contains(t, answer, "two tokens bound to proof keys")
			assert.Zero(t, hits.Load(), "the request is not sent")
		})
	}
}
