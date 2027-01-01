package gateway_test

import (
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/roots"
)

// The tests of the CA files of destinations (sluice ADR 0038).

// writeRoot writes the issuer's certificate to path, as a CA file holds it.
func writeRoot(t *testing.T, path string, is issuer) {
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: is.cert.Raw}), 0o600))
}

// pinned gives the gateway the CA file at path for each of the destinations.
func pinned(path string, destinations ...netip.AddrPort) func(*gateway.Config) {
	return func(c *gateway.Config) {
		file := roots.Follow(path, slog.New(slog.DiscardHandler))
		c.DestinationRoots = map[string]*roots.File{}
		for _, d := range destinations {
			c.DestinationRoots[gateway.DestinationKey(d.Addr().String(), d.Port())] = file
		}
	}
}

// refusedFor sends a CONNECT to at and checks that it is refused for reason.
func refusedFor(t *testing.T, f *fixture, at netip.AddrPort, reason string) {
	t.Helper()
	resp, _, _ := f.send(connectTo(at.String()))
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode, at)
	assert.Contains(t, body(t, resp), reason, at)
}

// taken sends a CONNECT to at and checks that the gateway takes the destination's certificate.
func taken(t *testing.T, f *fixture, at netip.AddrPort) {
	t.Helper()
	resp, _, _ := f.send(connectTo(at.String()))
	assert.Equal(t, http.StatusOK, resp.StatusCode, at)
}

const (
	unverified = "did not verify"
	noCA       = "no CA is read yet"
)

func TestDestinationRoots_StandInPlaceOfTheHostsForTheirDestinationAlone(t *testing.T) {
	own, system := newIssuer(t), newIssuer(t)
	at, other := netip.AddrPortFrom(publicAddr, 7443), netip.AddrPortFrom(publicAddr, 8443)
	path := filepath.Join(t.TempDir(), "ca.pem")
	writeRoot(t, path, own)
	f := newFixtureIn(t, t.TempDir(), pinned(path, at))
	f.roots.AddCert(system.cert)
	tb := table(at.String(), other.String())
	tb.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "GH_TOKEN", Secret: github}}
	tb.Secrets = []egressapi.Secret{secret{Value: value}.seal(github, at.String(), other.String())}
	require.NoError(t, f.gw.SetTable(tb))

	f.serveNamed(own, nil, publicAddr)
	url := "https://" + at.String() + "/x"
	sendsTheSecret(t, f, f.client(), url, at)
	sendsTheSecret(t, f, f.proxyClient(), "http://"+at.String()+"/x", at)
	refusedFor(t, f, other, unverified)

	hits := f.serveNamed(system, nil, publicAddr)
	refusedFor(t, f, at, unverified)
	assert.Zero(t, hits.Load())
	taken(t, f, other)

	hits = f.serveNamed(own, []string{publicAddr.String()}, publicAddr2)
	refusedFor(t, f, at, unverified) // the certificate is still one for the address
	assert.Zero(t, hits.Load())
}

func TestDestinationRoots_AreOfTheNameARequestNamesNotOfTheAddressItLeadsTo(t *testing.T) {
	const name = "api.github.com"
	own := newIssuer(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	writeRoot(t, path, own)
	// The file is given for the address the name leads to.
	f := newFixtureIn(t, t.TempDir(), pinned(path, netip.AddrPortFrom(publicAddr, 443)))
	system := newIssuer(t)
	f.roots.AddCert(system.cert)
	f.names[name] = []netip.Addr{publicAddr}
	require.NoError(t, f.gw.SetTable(boundTable([]string{name}, name)))

	f.serveNamed(own, []string{name}, publicAddr)
	resp, _, _ := f.send(connectTo(name + ":443"))
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode, "the address's CA is not the name's")
	assert.Contains(t, body(t, resp), unverified)

	f.serveNamed(system, []string{name}, publicAddr)
	resp, _, _ = f.send(connectTo(name + ":443"))
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestDestinationRoots_RefuseTheirDestinationUntilTheFileHoldsACertificate(t *testing.T) {
	own, system := newIssuer(t), newIssuer(t)
	at, other := netip.AddrPortFrom(publicAddr, 7443), netip.AddrPortFrom(publicAddr, 8443)
	path := filepath.Join(t.TempDir(), "ca.pem")
	f := newFixtureIn(t, t.TempDir(), pinned(path, at))
	f.roots.AddCert(system.cert)
	tb := table(at.String(), other.String())
	tb.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "GH_TOKEN", Secret: github}}
	tb.Secrets = []egressapi.Secret{secret{Value: value}.seal(github, at.String(), other.String())}
	require.NoError(t, f.gw.SetTable(tb))

	// The destination's certificate is one the host's roots take, so nothing falls back to them.
	hits := f.serveNamed(system, nil, publicAddr)
	taken(t, f, other)
	refusedFor(t, f, at, noCA)
	require.NoError(t, os.WriteFile(path, []byte("no certificate"), 0o600))
	refusedFor(t, f, at, noCA)
	assert.Zero(t, hits.Load())

	f.serveNamed(own, nil, publicAddr)
	writeRoot(t, path, own)
	taken(t, f, at)

	writeRoot(t, path, newIssuer(t))
	refusedFor(t, f, at, unverified)
}

func TestDestinationRoots_AreReadForEachRequestToAModelAPI(t *testing.T) {
	own := newIssuer(t)
	at := netip.AddrPortFrom(publicAddr2, 443)
	path := filepath.Join(t.TempDir(), "ca.pem")
	writeRoot(t, path, own)
	f := newFixtureIn(t, t.TempDir(), pinned(path, at))
	hits := f.serveNamed(own, nil, publicAddr2)
	tb := llmTable(egressapi.LLMAnthropic)
	tb.Workspaces[0].Hosts = []string{at.String()}
	tb.Secrets = []egressapi.Secret{secret{Value: llmKey, Provider: egressapi.ProviderLLM,
		LLM: &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m-a"}}}.seal(claude, at.String())}
	require.NoError(t, f.gw.SetTable(tb))
	status := func() int {
		resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
		_, err := io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		return resp.StatusCode
	}

	require.Equal(t, http.StatusOK, status())
	require.Equal(t, http.StatusOK, status())
	assert.Len(t, f.dials(), 2, "no connection is kept for the next request")
	writeRoot(t, path, newIssuer(t))
	assert.Equal(t, http.StatusBadGateway, status())
	assert.EqualValues(t, 2, hits.Load(), "nothing reaches the destination the new CA does not take")
}

func TestDestinationKey_IsOneForEachWayADestinationIsWritten(t *testing.T) {
	assert.Equal(t, gateway.DestinationKey("2001:db8::1", 443), gateway.DestinationKey("2001:DB8:0::1", 443))
	assert.Equal(t, gateway.DestinationKey("192.0.2.1", 443), gateway.DestinationKey("::ffff:192.0.2.1", 443))
	assert.Equal(t, gateway.DestinationKey("api.example.com", 443), gateway.DestinationKey("API.example.com.", 443))
	assert.NotEqual(t, gateway.DestinationKey("api.example.com", 443), gateway.DestinationKey("api.example.com", 8443))
}
