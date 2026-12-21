package gateway_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/provider/brokertest"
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
