package gateway_test

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/provider"
)

func TestDialer_RefusesUntilItsGatewayHoldsATable(t *testing.T) {
	d := gateway.NewDialer()
	_, err := d.DialContext(context.Background(), "tcp", "example.com:443")
	var refused *provider.DialError
	require.ErrorAs(t, err, &refused, "a dialer given to no gateway")
	assert.Equal(t, "the gateway holds no table", refused.Reason)

	newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Dialer = d })
	_, err = d.DialContext(context.Background(), "tcp", "example.com:443")
	require.ErrorAs(t, err, &refused, "a gateway that holds no table")
	assert.Equal(t, "the gateway holds no table", refused.Reason)
}

func TestClients_DialThroughTheAddressCheckAndFollowNoRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	d := gateway.NewDialer()
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Dialer = d })
	f.names["example.com"] = []netip.Addr{publicAddr}
	f.targets[publicAddr] = srv.Listener.Addr().String()
	require.NoError(t, f.gw.SetTable(table("api.example.com")))

	clients := map[string]*http.Client{"the token issuers'": gateway.TokenClient(d, roots), "the LLM listener's": gateway.LLMClient(d, roots)}
	for name, c := range clients {
		resp, err := c.Get("https://example.com/token")
		require.NoError(t, err, name)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusFound, resp.StatusCode, "%s: a redirect is the provider's answer, not a place to go", name)
	}

	f.names["example.com"] = []netip.Addr{machineAddr}
	// New clients, so no connection kept from the requests before is reused.
	clients = map[string]*http.Client{"the token issuers'": gateway.TokenClient(d, roots), "the LLM listener's": gateway.LLMClient(d, roots)}
	for name, c := range clients {
		_, err := c.Get("https://example.com/token")
		var refused *provider.DialError
		require.ErrorAs(t, err, &refused, name)
		assert.Equal(t, "the destination resolves only to addresses a workspace may not reach", refused.Reason, name)
	}
}
