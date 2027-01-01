package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/roots"
)

// Dialer is the gateway's address check as a dialer, for the clients the composition site makes
// before the gateway (docs/architecture/structure.md §Shape rules every project carries): a token
// provider's API and a model API are reached as a workspace's destination is, resolved once and
// admitted by the address check with the prefixes of the table the gateway holds, so a secret cannot
// lead the gateway to the host or another workspace either. It is given to one Gateway, in
// Config.Dialer, and refuses every connection until that gateway holds a table.
type Dialer struct {
	gw atomic.Pointer[Gateway]
}

// NewDialer returns a Dialer bound to no gateway yet.
func NewDialer() *Dialer { return &Dialer{} }

// DialContext connects to addr, a host and port, through the address check of the gateway the
// Dialer was given to, at a public address alone. A refusal is a *core.AddressRefusal with its reason.
func (d *Dialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	return d.dial(addr, provider{reach: core.ReachPublic})
}

// dialModelAPI returns DialContext for the LLM listener's client and the model API of secret, which may
// be at an internal address (sluice ADR 0019) that is set for it. The zero secret has none set.
func (d *Dialer) dialModelAPI(secret core.SecretRef) dialFunc {
	return func(_ context.Context, _, addr string) (net.Conn, error) {
		return d.dial(addr, provider{core.ReachInternal, secret})
	}
}

func (d *Dialer) dial(addr string, to provider) (net.Conn, error) {
	g := d.gw.Load()
	if g == nil {
		return nil, &core.AddressRefusal{Reason: "the gateway holds no table"}
	}
	c, err := g.dialChecked(addr, to)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// noRedirect keeps an answer that redirects as the provider's answer, not a place to send a key or
// a token to.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// A client of a token provider or a model API keeps a connection for its next request for
// idleProvider, and at most maxIdleProvider of them, for a model API those of each secret.
const (
	idleProvider    = 90 * time.Second
	maxIdleProvider = 32
)

// dialFunc is http.Transport's DialContext.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// transport dials with dial and verifies a destination's certificate against roots, the host's
// trust store when nil.
func transport(dial dialFunc, roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		DialContext:     dial,
		MaxIdleConns:    maxIdleProvider,
		IdleConnTimeout: idleProvider,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
}

// TokenClient returns the client the token issuers ask a token provider with: it dials through d,
// verifies with roots, follows no redirect and bounds each request.
func TokenClient(d *Dialer, roots *x509.CertPool) *http.Client {
	return &http.Client{Timeout: requestTimeout, CheckRedirect: noRedirect, Transport: transport(d.DialContext, roots)}
}

// modelAPIHeaders is how long a model API has to begin its answer.
const modelAPIHeaders = 5 * time.Minute

// forSecret is the context's key of the core.SecretRef a request to a model API is sent for.
type forSecret struct{}

// modelAPIs sends a request to a model API over connections of its secret's own, so that one made to an
// address set for one secret never carries a request of another at the same host.
type modelAPIs struct {
	dialer *Dialer
	roots  *x509.CertPool
	mu     sync.Mutex
	each   map[core.SecretRef]*http.Transport
}

// of returns the transport of secret.
func (m *modelAPIs) of(secret core.SecretRef) *http.Transport {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.each[secret]
	if t == nil {
		t = transport(m.dialer.dialModelAPI(secret), m.roots)
		t.ResponseHeaderTimeout = modelAPIHeaders
		m.each[secret] = t
	}
	return t
}

func (m *modelAPIs) RoundTrip(r *http.Request) (*http.Response, error) {
	secret, _ := r.Context().Value(forSecret{}).(core.SecretRef)
	if f := m.destinationRoots(r.URL); f != nil {
		// A connection of its own, so that each request is verified against what the file holds now.
		t := transport(m.dialer.dialModelAPI(secret), nil)
		t.TLSClientConfig = f.ClientConfig(r.URL.Hostname())
		t.ResponseHeaderTimeout = modelAPIHeaders
		t.DisableKeepAlives = true
		return t.RoundTrip(r)
	}
	return m.of(secret).RoundTrip(r)
}

// destinationRoots returns the CA file of the destination u names, nil when it has none.
func (m *modelAPIs) destinationRoots(u *url.URL) *roots.File {
	g := m.dialer.gw.Load()
	if g == nil {
		return nil
	}
	port := uint16(443)
	if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil {
		port = uint16(p)
	}
	return g.destinationRoots(u.Hostname(), port)
}

// CloseIdleConnections closes the connections no request is on, and drops every secret's transport, of
// which the table may hold others now. A dropped one closes a connection its last request leaves.
func (m *modelAPIs) CloseIdleConnections() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.each {
		t.CloseIdleConnections()
	}
	clear(m.each)
}

// LLMClient returns the client the LLM listener sends a request on to a model API with: it dials
// through d, at an internal address too, verifies with roots and follows no redirect. A model API's answer may stream for
// minutes, so only its headers are bounded.
func LLMClient(d *Dialer, roots *x509.CertPool) *http.Client {
	return &http.Client{CheckRedirect: noRedirect, Transport: &modelAPIs{dialer: d, roots: roots, each: map[core.SecretRef]*http.Transport{}}}
}
