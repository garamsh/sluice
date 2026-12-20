package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/garamsh/sluice/internal/provider"
)

// Dialer is the gateway's address check as a dialer, for the clients the composition site makes
// before the gateway (docs/architecture/structure.md §Shape rules every project carries): a token
// provider's API and a model API are reached as a workspace's destination is, resolved once and
// admitted by the address check against the forbidden prefixes of the table the gateway holds, so
// a secret cannot lead the gateway to the host or a Machine either. It is given to one Gateway, in
// Config.Dialer, and refuses every connection until that gateway holds a table.
type Dialer struct {
	gw atomic.Pointer[Gateway]
}

// NewDialer returns a Dialer bound to no gateway yet.
func NewDialer() *Dialer { return &Dialer{} }

// DialContext connects to addr, a host and port, through the address check of the gateway the
// Dialer was given to. A refusal is a *provider.DialError with its reason.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	g := d.gw.Load()
	if g == nil {
		return nil, &provider.DialError{Reason: "the gateway holds no table"}
	}
	return g.dialChecked(ctx, network, addr)
}

// noRedirect keeps an answer that redirects as the provider's answer, not a place to send a key or
// a token to.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// transport dials through d and verifies a destination's certificate against roots, the host's
// trust store when nil.
func transport(d *Dialer, roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		DialContext:     d.DialContext,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
}

// TokenClient returns the client the token issuers ask a token provider with: it dials through d,
// verifies with roots, follows no redirect and bounds each request.
func TokenClient(d *Dialer, roots *x509.CertPool) *http.Client {
	return &http.Client{Timeout: requestTimeout, CheckRedirect: noRedirect, Transport: transport(d, roots)}
}

// LLMClient returns the client the LLM listener sends a request on to a model API with: it dials
// through d, verifies with roots and follows no redirect. A model API's answer may stream for
// minutes, so only its headers are bounded.
func LLMClient(d *Dialer, roots *x509.CertPool) *http.Client {
	t := transport(d, roots)
	t.ResponseHeaderTimeout = 5 * time.Minute
	return &http.Client{CheckRedirect: noRedirect, Transport: t}
}
