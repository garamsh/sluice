package provider

import (
	"context"
	"crypto/tls"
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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/roots"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// BrokerReuse is the longest a token the token broker issued is reused, however late it expires:
// a connection the broker revokes stops working within it (sluice ADR 0008, mvmd ADR 0174 item 5).
const BrokerReuse = 5 * time.Minute

// forbiddenHeaders are the headers a broker's answer may not name: those that frame the request or
// concern one connection, which the gateway writes itself.
var forbiddenHeaders = []string{"Host", "Content-Length", "Transfer-Encoding", "Trailer", "Connection",
	"Proxy-Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Authenticate", "TE", "Upgrade"}

// BrokerKey is whom the token broker issues a token for: the workspace, by its id and the Sandbox
// and principal the table gives it, and the app connection. A token is kept per key, so a table
// that gives a workspace another Sandbox or principal never reuses the other's token.
type BrokerKey struct {
	Workspace  string
	Sandbox    core.Sandbox
	Principal  string
	Connection string
}

// Issued is what the token broker answered: the token, the destinations it may go to, the header
// it goes in, canonical, and the scheme before it, empty for none.
type Issued struct {
	Token  string
	Hosts  []core.Destination
	Header string
	Scheme string
}

// Allows reports whether one of the answer's destinations matches host and port.
func (i Issued) Allows(host string, port uint16) bool {
	return slices.ContainsFunc(i.Hosts, func(d core.Destination) bool { return d.Matches(host, port) })
}

// HeaderValue returns the value of the header the token goes in: the scheme, a space and the
// token, or the token alone.
func (i Issued) HeaderValue() string {
	if i.Scheme == "" {
		return i.Token
	}
	return i.Scheme + " " + i.Token
}

// Broker asks the caller's token broker, over sluice.token.v1.TokenBroker, for the access token of
// an app connection for a workspace, and keeps each in memory alone until the earlier of its expiry
// and BrokerReuse. It never writes a token anywhere, and its errors never hold one.
type Broker struct {
	conn      *grpc.ClientConn
	client    tokenv1.TokenBrokerClient
	tokenFile string

	mu    sync.Mutex
	slots map[BrokerKey]*brokerSlot
}

// brokerSlot is one key's token. mu is held while it is asked for, so concurrent requests for the
// key wait for one answer instead of each asking.
type brokerSlot struct {
	mu     sync.Mutex
	issued Issued
	until  time.Time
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
// NewBroker.
func NewBroker(target, tokenFile, caFile string, log *slog.Logger) (*Broker, error) {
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
		creds = credentials.NewTLS(conf)
	default:
		return nil, fmt.Errorf("the token broker %q is not unix:///<path> or dns:///<host>:<port>", target)
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("the token broker %q: %w", target, err)
	}
	return &Broker{conn: conn, client: tokenv1.NewTokenBrokerClient(conn), tokenFile: tokenFile, slots: map[BrokerKey]*brokerSlot{}}, nil
}

// Close closes the connection to the token broker.
func (b *Broker) Close() error { return b.conn.Close() }

// Token returns the token for key at now: the one it holds while now is before the earlier of its
// expiry and BrokerReuse after it was asked for, else one it asks the token broker for. The error
// is an *Error, whose reason names the refusal's gRPC code but never what the broker wrote, the
// gateway's own token or an access token.
func (b *Broker) Token(ctx context.Context, key BrokerKey, now time.Time) (Issued, error) {
	b.mu.Lock()
	s := b.slots[key]
	if s == nil {
		s = &brokerSlot{}
		b.slots[key] = s
	}
	b.mu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issued.Token != "" && now.Before(s.until) {
		return s.issued, nil
	}
	s.issued, s.until = Issued{}, time.Time{}
	if b.tokenFile != "" {
		raw, err := os.ReadFile(b.tokenFile)
		tok := strings.TrimSpace(string(raw))
		clear(raw)
		if err != nil || !headerSafe(tok) {
			return Issued{}, &Error{"the gateway's token file could not be read, is empty or is not one token"}
		}
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok)
	}
	req := &tokenv1.IssueTokenRequest{Connection: key.Connection, Principal: key.Principal, Workspace: &tokenv1.Workspace{}}
	if key.Sandbox != (core.Sandbox{}) {
		req.Workspace.Sandbox = &tokenv1.Sandbox{Namespace: key.Sandbox.Namespace, Name: key.Sandbox.Name, Uid: key.Sandbox.UID}
	}
	resp, err := b.client.IssueToken(ctx, req)
	if err != nil {
		return Issued{}, &Error{refusalOf(err)}
	}
	issued, expires, err := answerOf(resp)
	if err != nil {
		return Issued{}, err
	}
	if !now.Before(expires) {
		return Issued{}, &Error{"the token broker's token has already expired"}
	}
	s.issued, s.until = issued, now.Add(BrokerReuse)
	if expires.Before(s.until) {
		s.until = expires
	}
	return issued, nil
}

// Forget drops the tokens of every key keep does not hold, so a workspace or a connection a table
// no longer names leaves no token behind.
func (b *Broker) Forget(keep func(BrokerKey) bool) {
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

// answerOf returns the answer as an Issued and its expiry, or refuses one whose token is not a run
// of visible ASCII, that has no expiry, whose hosts are not 1 to egressapi.MaxHosts destinations,
// whose header is not an HTTP field name or is one the gateway writes itself, or whose scheme is
// not empty or an HTTP token.
func answerOf(r *tokenv1.IssueTokenResponse) (Issued, time.Time, error) {
	h := r.GetHeader()
	name := http.CanonicalHeaderKey(h.GetName())
	switch {
	case !headerSafe(r.GetAccessToken()):
		return Issued{}, time.Time{}, &Error{"the token broker's answer holds no token"}
	case r.GetExpiresAt() == nil || r.GetExpiresAt().CheckValid() != nil:
		return Issued{}, time.Time{}, &Error{"the token broker's answer has no expiry"}
	case len(r.GetHosts()) == 0 || len(r.GetHosts()) > egressapi.MaxHosts:
		return Issued{}, time.Time{}, &Error{fmt.Sprintf("the token broker's answer names no host or more than %d", egressapi.MaxHosts)}
	case !httpToken(name) || slices.ContainsFunc(forbiddenHeaders, func(f string) bool { return strings.EqualFold(f, name) }):
		return Issued{}, time.Time{}, &Error{"the token broker's answer names no header the gateway puts a token in"}
	case h.GetScheme() != "" && !httpToken(h.GetScheme()):
		return Issued{}, time.Time{}, &Error{"the token broker's answer names a scheme that is not an HTTP token"}
	}
	hosts := make([]core.Destination, 0, len(r.GetHosts()))
	for _, s := range r.GetHosts() {
		d, err := egressapi.ParseDestination(s)
		if err != nil {
			return Issued{}, time.Time{}, &Error{"the token broker's answer names a host that is not a destination"}
		}
		hosts = append(hosts, core.NewDestination(d.Name(), d.Wildcard(), d.Port()))
	}
	return Issued{Token: r.GetAccessToken(), Hosts: hosts, Header: name, Scheme: h.GetScheme()}, r.GetExpiresAt().AsTime(), nil
}

// httpToken reports whether s is an HTTP token (RFC 9110 §5.6.2), as a field name and an
// authentication scheme are.
func httpToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c))
	})
}
