package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/roots"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// MaxUserAgentComment is the longest User-Agent comment, in bytes, a broker's answer may name.
const MaxUserAgentComment = 256

// BrokerReuse is the longest a token the token broker issued is reused, however late it expires:
// a connection the broker revokes stops working within it (sluice ADR 0008, mvmd ADR 0174 item 5).
const BrokerReuse = 5 * time.Minute

// forbiddenHeaders are the headers a broker's answer may not name: those that frame the request or
// concern one connection, which the gateway writes itself.
var forbiddenHeaders = []string{"Host", "Content-Length", "Transfer-Encoding", "Trailer", "Connection",
	"Proxy-Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Authenticate", "TE", "Upgrade"}

// Broker asks the caller's token broker, over sluice.token.v1.TokenBroker, for the access token of
// an app connection for a workspace, and keeps each in memory alone until the earlier of its expiry
// and BrokerReuse, or until the broker says to drop it over DiscardTokens (sluice ADR 0034). It
// never writes a token anywhere, and its errors never hold one.
type Broker struct {
	conn   *grpc.ClientConn
	client tokenv1.TokenBrokerClient
	// discards is the connection the DiscardTokens stream alone is on, so its keepalive pings, and
	// a broker closing a connection over them, never reach a call for a token.
	discards      *grpc.ClientConn
	stopDiscards  context.CancelFunc
	discardsEnded chan struct{}
	log           *slog.Logger
	tokenFile     string
	proofKey      func() (*ecdsa.PrivateKey, error)
	// certFile and keyFile are the client certificate a dns:/// broker is shown, and its key.
	certFile, keyFile string

	mu    sync.Mutex
	slots map[core.BrokerKey]*brokerSlot
}

// brokerSlot is one key's token and the proof key made for it, which lives and goes with it. mu is
// held while it is asked for, so concurrent requests for the key wait for one answer instead of
// each asking.
type brokerSlot struct {
	// dropped is set when the broker's tokens are discarded, and is guarded by Broker.mu: nothing
	// the slot holds or is being asked for is used after it.
	dropped bool

	mu     sync.Mutex
	issued core.Issued
	proof  *ecdsa.PrivateKey
	until  time.Time
}

// WithClientCert shows a dns:/// token broker the client certificate certFile holds in PEM, with
// the key keyFile holds, such as the X.509-SVID a SPIFFE Workload API helper writes on a cluster:
// the device's identity, which names no bot (sluice ADR 0016). Both files are read again at each
// new connection, so a rotated pair is shown on the next one with no restart; a pair that cannot be
// read fails the connection, and so the calls, and is logged by its files, never its key.
func WithClientCert(certFile, keyFile string) BrokerOption {
	return func(b *Broker) { b.certFile, b.keyFile = certFile, keyFile }
}

// BrokerOption changes a Broker NewBroker makes.
type BrokerOption func(*Broker)

// WithProofKeys makes each proof key with gen in place of a new ECDSA P-256 key, so a test can see
// the private keys it must find nowhere.
func WithProofKeys(gen func() (*ecdsa.PrivateKey, error)) BrokerOption {
	return func(b *Broker) { b.proofKey = gen }
}

// NewBroker returns a Broker that asks the token broker at target: "unix:///<path>", a Unix socket,
// over which it sends no TLS, or "dns:///<host>:<port>", over TLS that verifies the broker's
// certificate against the roots caFile holds in PEM, or the host's when caFile is empty. caFile is
// read again at each handshake, so a new connection trusts the roots it holds then and an open one
// is kept; a read that fails or finds no PEM keeps the roots last read and is logged to log.
// tokenFile, when set, is read again before each call, and what it holds, trimmed, is sent as a
// bearer token in the call's authorization metadata, as a projected service account token is on a
// cluster; when empty, nothing is sent, as on a PC, where the socket's permissions authenticate the
// gateway. It connects lazily: a broker not yet up refuses the calls made before it is, not
// NewBroker. It refuses a client certificate without its key, a key without its certificate, and
// either for a unix:/// broker.
func NewBroker(target, tokenFile, caFile string, log *slog.Logger, opts ...BrokerOption) (*Broker, error) {
	b := &Broker{tokenFile: tokenFile, log: log, slots: map[core.BrokerKey]*brokerSlot{},
		proofKey: func() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }}
	for _, o := range opts {
		o(b)
	}
	if (b.certFile == "") != (b.keyFile == "") {
		return nil, errors.New("a token broker's client certificate needs its key, and the key its certificate")
	}
	u, err := url.Parse(target)
	if err != nil || u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("the token broker %q is not unix:///<path> or dns:///<host>:<port>", target)
	}
	var creds credentials.TransportCredentials
	switch u.Scheme {
	case "unix":
		if u.Path == "" || !strings.HasPrefix(u.Path, "/") {
			return nil, fmt.Errorf("the token broker %q names no absolute socket path", target)
		}
		if caFile != "" {
			return nil, errors.New("a token broker at a unix socket takes no CA file: it is reached without TLS")
		}
		if b.certFile != "" {
			return nil, errors.New("a token broker at a unix socket takes no client certificate: it is reached without TLS")
		}
		creds = insecure.NewCredentials()
	case "dns":
		host, port, err := net.SplitHostPort(strings.TrimPrefix(u.Path, "/"))
		if p, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || p == 0 {
			return nil, fmt.Errorf("the token broker %q names no host and port", target)
		}
		conf := &tls.Config{MinVersion: tls.VersionTLS12}
		if caFile != "" {
			f, err := roots.Load(caFile, log)
			if err != nil {
				return nil, fmt.Errorf("the token broker's CA file: %w", err)
			}
			conf = f.ClientConfig(host)
		}
		if b.certFile != "" {
			conf.GetClientCertificate = (&clientPair{certFile: b.certFile, keyFile: b.keyFile, log: log}).certificate
		}
		creds = credentials.NewTLS(conf)
	default:
		return nil, fmt.Errorf("the token broker %q is not unix:///<path> or dns:///<host>:<port>", target)
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("the token broker %q: %w", target, err)
	}
	discards, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: discardPingAfter, Timeout: discardPingTimeout}))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("the token broker %q: %w", target, err), conn.Close())
	}
	b.conn, b.client, b.discards = conn, tokenv1.NewTokenBrokerClient(conn), discards
	ctx, stop := context.WithCancel(context.Background())
	b.stopDiscards, b.discardsEnded = stop, make(chan struct{})
	go b.followDiscards(ctx)
	return b, nil
}

// Close ends the DiscardTokens stream and closes the connections to the token broker.
func (b *Broker) Close() error {
	b.stopDiscards()
	<-b.discardsEnded
	return errors.Join(b.discards.Close(), b.conn.Close())
}

// Token returns the token for key at now: the one it holds while now is before the earlier of its
// expiry and BrokerReuse after it was asked for, else one it asks the token broker for, sending the
// public half of a proof key it makes for that token alone and holds in memory with it. A token
// discarded while it was asked for is not returned: it asks again. The error is an *Error, whose
// reason names the refusal's gRPC code but never what the broker wrote, the gateway's own token or
// an access token.
func (b *Broker) Token(ctx context.Context, key core.BrokerKey, now time.Time) (core.Issued, error) {
	for {
		b.mu.Lock()
		s := b.slots[key]
		if s == nil {
			s = &brokerSlot{}
			b.slots[key] = s
		}
		b.mu.Unlock()

		issued, err := b.tokenIn(ctx, s, key, now)
		b.mu.Lock()
		dropped := s.dropped
		b.mu.Unlock()
		if err != nil || !dropped {
			return issued, err
		}
	}
}

// tokenIn returns the token s holds for key at now, or asks for one and keeps it in s. It asks
// nothing for a dropped slot, whose answer Token does not use.
func (b *Broker) tokenIn(ctx context.Context, s *brokerSlot, key core.BrokerKey, now time.Time) (core.Issued, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b.mu.Lock()
	dropped := s.dropped
	b.mu.Unlock()
	if dropped {
		return core.Issued{}, nil
	}
	if s.issued.Token != "" && now.Before(s.until) {
		return s.issued, nil
	}
	s.issued, s.proof, s.until = core.Issued{}, nil, time.Time{}
	ctx, err := b.authorize(ctx)
	if err != nil {
		return core.Issued{}, err
	}
	proof, err := b.proofKey()
	if err != nil {
		return core.Issued{}, &Error{"the gateway could not make a proof key"}
	}
	jwk, err := jwkOf(&proof.PublicKey)
	if err != nil {
		return core.Issued{}, &Error{"the gateway could not make a proof key"}
	}
	req := &tokenv1.IssueTokenRequest{Connection: key.Connection, Principal: key.Principal, Workspace: &tokenv1.Workspace{Id: key.Workspace}, ProofJwk: jwk}
	if key.Sandbox != (core.Sandbox{}) {
		req.Workspace.Sandbox = &tokenv1.Sandbox{Namespace: key.Sandbox.Namespace, Name: key.Sandbox.Name, Uid: key.Sandbox.UID}
	}
	if c := key.Container; c != (core.Container{}) {
		req.Workspace.Container = &tokenv1.Container{PodUid: c.PodUID, Name: c.Name, Namespace: c.Namespace, Pod: c.Pod}
	}
	resp, err := b.client.IssueToken(ctx, req)
	if err != nil {
		return core.Issued{}, &Error{refusalOf(err)}
	}
	issued, expires, bound, err := answerOf(resp)
	if err != nil {
		return core.Issued{}, err
	}
	if bound {
		issued.Proof = newDPoP(proof, jwk, issued.Token)
	}
	if !now.Before(expires) {
		return core.Issued{}, &Error{"the token broker's token has already expired"}
	}
	s.issued, s.proof, s.until = issued, proof, now.Add(BrokerReuse)
	if expires.Before(s.until) {
		s.until = expires
	}
	return issued, nil
}

// authorize returns ctx with the token the token file holds now as the call's authorization
// metadata, or ctx itself with no token file.
func (b *Broker) authorize(ctx context.Context) (context.Context, error) {
	if b.tokenFile == "" {
		return ctx, nil
	}
	raw, err := os.ReadFile(b.tokenFile)
	tok := strings.TrimSpace(string(raw))
	clear(raw)
	if err != nil || !headerSafe(tok) {
		return ctx, &Error{"the gateway's token file could not be read, is empty or is not one token"}
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok), nil
}

// Forget drops the tokens, and the proof keys made for them, of every key keep does not hold, so a
// workspace, a Sandbox, a container or a connection a table no longer names leaves no token and no key behind.
func (b *Broker) Forget(keep func(core.BrokerKey) bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key := range b.slots {
		if !keep(key) {
			delete(b.slots, key)
		}
	}
}

// refusalOf returns why a call to the token broker failed, by its gRPC code alone: what the broker
// wrote in its message is not read, so a record never carries it.
func refusalOf(err error) string {
	switch code := status.Code(err); code {
	case codes.PermissionDenied:
		return "the token broker refused the connection to the workspace (PermissionDenied)"
	case codes.NotFound:
		return "the token broker holds no such connection (NotFound)"
	case codes.FailedPrecondition:
		return "the connection has expired or was revoked (FailedPrecondition)"
	case codes.Unavailable:
		return "the token broker could not be reached (Unavailable)"
	case codes.DeadlineExceeded:
		return "the token broker did not answer in time (DeadlineExceeded)"
	case codes.Unauthenticated:
		return "the token broker did not accept the gateway's credentials (Unauthenticated)"
	default:
		return "the token broker failed (" + code.String() + ")"
	}
}

// answerOf returns the answer as a core.Issued, its expiry and whether the broker bound the token
// to the proof key, or refuses one whose token is not a run of visible ASCII, that has no expiry,
// whose hosts are not 1 to egressapi.MaxHosts destinations, whose header is not an HTTP field name
// or is one the gateway writes itself, whose scheme is not empty or an HTTP token, whose token
// type is not empty, Bearer or DPoP, or whose User-Agent comment is not empty or one comment.
func answerOf(r *tokenv1.IssueTokenResponse) (core.Issued, time.Time, bool, error) {
	h := r.GetHeader()
	name := http.CanonicalHeaderKey(h.GetName())
	switch {
	case !headerSafe(r.GetAccessToken()):
		return core.Issued{}, time.Time{}, false, &Error{"the token broker's answer holds no token"}
	case r.GetExpiresAt() == nil || r.GetExpiresAt().CheckValid() != nil:
		return core.Issued{}, time.Time{}, false, &Error{"the token broker's answer has no expiry"}
	case len(r.GetHosts()) == 0 || len(r.GetHosts()) > egressapi.MaxHosts:
		return core.Issued{}, time.Time{}, false, &Error{fmt.Sprintf("the token broker's answer names no host or more than %d", egressapi.MaxHosts)}
	case !httpToken(name) || slices.ContainsFunc(forbiddenHeaders, func(f string) bool { return strings.EqualFold(f, name) }):
		return core.Issued{}, time.Time{}, false, &Error{"the token broker's answer names no header the gateway puts a token in"}
	case h.GetScheme() != "" && !httpToken(h.GetScheme()):
		return core.Issued{}, time.Time{}, false, &Error{"the token broker's answer names a scheme that is not an HTTP token"}
	case !userAgentComment(r.GetUserAgentComment()):
		return core.Issued{}, time.Time{}, false, &Error{fmt.Sprintf("the token broker's answer names a User-Agent comment that is not visible ASCII and single spaces, with no parenthesis or backslash, of at most %d bytes", MaxUserAgentComment)}
	}
	var bound bool
	switch t := r.GetTokenType(); {
	case strings.EqualFold(t, "DPoP"):
		bound = true
	case t != "" && !strings.EqualFold(t, "Bearer"):
		return core.Issued{}, time.Time{}, false, &Error{"the token broker's answer names a token type that is neither Bearer nor DPoP"}
	}
	hosts := make([]core.Destination, 0, len(r.GetHosts()))
	for _, s := range r.GetHosts() {
		d, err := egressapi.ParseHost(s)
		if err != nil {
			return core.Issued{}, time.Time{}, false, &Error{"the token broker's answer names a host that is not a destination"}
		}
		if a := d.Addr(); a.IsValid() {
			hosts = append(hosts, core.NewAddressDestination(a, d.Port()))
			continue
		}
		hosts = append(hosts, core.NewDestination(d.Name(), d.Wildcard(), d.Port()))
	}
	return core.Issued{Token: r.GetAccessToken(), Hosts: hosts, Header: name, Scheme: h.GetScheme(), UserAgent: r.GetUserAgentComment()},
		r.GetExpiresAt().AsTime(), bound, nil
}

// userAgentComment reports whether c is empty or can be put in a User-Agent as one comment: at most
// MaxUserAgentComment bytes of visible ASCII with single spaces between them, and no parenthesis or
// backslash, which would end the comment or quote a character in it (RFC 9110 §5.6.5).
func userAgentComment(c string) bool {
	if c == "" {
		return true
	}
	return len(c) <= MaxUserAgentComment && c[0] != ' ' && c[len(c)-1] != ' ' && !strings.Contains(c, "  ") &&
		!strings.ContainsFunc(c, func(r rune) bool { return r < ' ' || r > '~' || r == '(' || r == ')' || r == '\\' })
}

// httpToken reports whether s is an HTTP token (RFC 9110 §5.6.2), as a field name and an
// authentication scheme are.
func httpToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c))
	})
}

// jwkOf returns pub, a P-256 key, as a JSON Web Key (RFC 7517) holding crv, kty, x and y alone, in
// that order and with no space: the form RFC 7638 hashes for the key's thumbprint.
func jwkOf(pub *ecdsa.PublicKey) (string, error) {
	b, err := pub.Bytes()
	if err != nil || len(b) != 65 {
		return "", errors.New("not an uncompressed P-256 point")
	}
	enc := base64.RawURLEncoding
	return `{"crv":"P-256","kty":"EC","x":"` + enc.EncodeToString(b[1:33]) + `","y":"` + enc.EncodeToString(b[33:]) + `"}`, nil
}
