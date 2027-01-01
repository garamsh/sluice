package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/garamsh/sluice/internal/core"
)

const (
	// maxRequestHeader bounds the request line and headers the gateway reads before it answers.
	maxRequestHeader = 64 << 10
	// requestTimeout bounds how long the gateway waits for a request's line and headers.
	requestTimeout = 30 * time.Second
	// dialTimeout bounds each connection to a destination address.
	dialTimeout = 10 * time.Second
)

// record is what one log line of the gateway holds: never a header value, a path or a query, since
// a workspace's request may carry credentials of its own there (mvmd ADR 0081 item 8).
type record struct {
	source netip.Addr
	// socket is the path of the workspace's socket the connection came in on, in place of source.
	socket string
	// via is the listener the connection came in on: proxy, http, tls, tcp or dns. No log line holds it.
	via       string
	workspace string
	method    string
	host      string
	port      uint16
}

func (r record) attrs() []any {
	a := []any{"source", r.source.String()}
	if r.socket != "" {
		a = []any{"socket", r.socket}
	}
	a = append(a, "workspace", r.workspace, "method", r.method, "host", r.host)
	if r.port != 0 {
		a = append(a, "port", r.port)
	}
	return a
}

// refusal is an answer the gateway gives instead of a tunnel: its status and the reason, which the
// log records and the workspace reads as told gives it.
type refusal struct {
	status int
	reason string
}

// The refusals of a name that leads nowhere: for one the workspace's hosts name, unresolved and
// insideOnly; for another, unnamed and unnamedInside, which the log tells apart and the workspace is
// told the same of, so that it cannot learn which names exist inside.
var (
	unresolved    = refusal{http.StatusBadGateway, "the destination did not resolve"}
	insideOnly    = refusal{http.StatusForbidden, "the destination resolves only to addresses a workspace may not reach"}
	unnamed       = refusal{http.StatusBadGateway, "the destination, which the hosts do not name, did not resolve"}
	unnamedInside = refusal{http.StatusBadGateway, "the destination, which the hosts do not name, resolves only to addresses a workspace may not reach"}
)

// notSet is the refusal of a destination whose every admissible address is one not set for it (sluice ADR
// 0028). The name is one the workspace's hosts name, or its model API's, so the workspace is told.
var notSet = refusal{http.StatusForbidden, "the destination resolves only to internal addresses that are not set for it"}

// The refusals of a limited name's address (sluice ADR 0026), which the workspace is told as
// insideOnly, or for a name its hosts do not name as unnamedInside.
var (
	limitedPort        = refusal{http.StatusForbidden, "the destination is at a limited name's address, on a port not open there"}
	limitedUnknown     = refusal{http.StatusForbidden, "the hosts do not name the destination, and a limited name's addresses are not known"}
	unnamedLimitedPort = refusal{http.StatusBadGateway, "the destination, which the hosts do not name, is at a limited name's address, on a port not open there"}
	unnamedUnknown     = refusal{http.StatusBadGateway, "the hosts do not name the destination's name, and a limited name's addresses are not known"}
)

// ofUnnamed is each refusal of an address as it is for a name the workspace's hosts do not name.
var ofUnnamed = map[refusal]refusal{unresolved: unnamed, insideOnly: unnamedInside, limitedPort: unnamedLimitedPort, limitedUnknown: unnamedUnknown}

// told is the reason the workspace reads.
func (r refusal) told() string {
	switch r {
	case unnamed, unnamedInside, unnamedLimitedPort, unnamedUnknown:
		return "the destination did not resolve to an address the workspace may reach"
	case limitedPort, limitedUnknown:
		return insideOnly.reason
	}
	return r.reason
}

func (g *Gateway) refuse(c io.Writer, rec record, r refusal) {
	g.conf.Log.Warn("egress refused", append(rec.attrs(), "outcome", "refused", "status", r.status, "reason", r.reason)...)
	g.metrics.Connection(rec.workspace, rec.via, "refused")
	answerRefusal(c, r)
}

// answerRefusal writes the answer of r to c.
func answerRefusal(c io.Writer, r refusal) {
	body := r.told() + "\n"
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		r.status, http.StatusText(r.status), len(body), body)
}

// serve answers one connection: one request, and for a CONNECT it carries, the tunnel after it.
func (g *Gateway) serve(c *held) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(g.ctx, func() { _ = c.Close() })
	defer stop()

	rec := record{via: "proxy", source: c.source}
	if c.tag != nil {
		rec.socket = c.tag.path
	}
	_ = c.SetReadDeadline(time.Now().Add(requestTimeout))
	limited := &io.LimitedReader{R: c, N: maxRequestHeader}
	br := bufio.NewReader(limited)
	req, err := http.ReadRequest(br)
	if err != nil {
		g.refuse(c, rec, refusal{http.StatusBadRequest, "the request could not be read as HTTP"})
		return
	}
	rec.method = req.Method

	st := g.state.Load()
	if st == nil {
		g.refuse(c, rec, refusal{http.StatusServiceUnavailable, "the gateway holds no table"})
		return
	}
	ws, reason, ok := st.workspaceOf(c.source, c.tag)
	if !ok {
		rec.host = hostOf(req)
		g.refuse(c, rec, refusal{http.StatusForbidden, reason})
		return
	}
	rec.workspace = ws.ID
	if req.Method != http.MethodConnect {
		g.forward(c, req, limited, st, ws, rec)
		return
	}
	host, port, ok := splitAuthority(req.RequestURI)
	rec.host, rec.port = host, port
	if !ok {
		g.refuse(c, rec, refusal{http.StatusBadRequest, "the CONNECT target is not a host and a port"})
		return
	}
	if !ws.Permits(host, port) {
		g.refuse(c, rec, refusal{http.StatusForbidden, "the destination is not one of the workspace's hosts"})
		return
	}
	up, r := g.connect(c, host, port, toward{}, st, ws)
	if up == nil {
		g.refuse(c, rec, r)
		return
	}
	defer func() { _ = up.Close() }()
	stopUp := context.AfterFunc(g.ctx, func() { _ = up.Close() })
	defer stopUp()

	_ = c.SetReadDeadline(time.Time{})
	limited.N = math.MaxInt64
	if a := st.authorities[ws.ID]; a != nil && a.Covers(host, port) && ws.Names(host, port) {
		g.intercept(&bufferedConn{Conn: c, r: br}, c, up, st, ws, a, rec, false)
		return
	}
	if _, err := io.WriteString(c, established); err != nil {
		return
	}
	sent, received := tunnel(c, br, up)
	g.conf.Log.Info("egress tunnel", append(rec.attrs(), "outcome", "carried", "bytesSent", sent, "bytesReceived", received)...)
	g.metrics.Connection(rec.workspace, rec.via, "carried")
}

// forward carries one request in absolute form, http://, which req is, to its host (mvmd ADR 0081 item
// 5). To a host a secret the workspace binds is allowed for, it goes over TLS that verifies the
// host's certificate, with the secrets put in, so the workspace needs no CA (item 13); to another
// of the workspace's hosts, as plain HTTP with nothing put in. A URL that names no port is the
// entry of port 443 when a bound secret is allowed for it, and of port 80 otherwise
// (docs/architecture/egress.md). limited bounds what is read of c until the request is taken.
func (g *Gateway) forward(c *held, req *http.Request, limited *io.LimitedReader, st *state, ws core.Workspace, rec record) {
	rec.host = hostOf(req)
	if req.URL == nil || req.URL.Scheme != "http" || req.URL.Host == "" {
		g.refuse(c, rec, refusal{http.StatusBadRequest, "a request other than CONNECT names an http:// URL in absolute form"})
		return
	}
	to, ok := route(req.URL, ws)
	rec.port = to.port
	if !ok {
		g.refuse(c, rec, refusal{http.StatusForbidden, "the destination is not one of the workspace's hosts"})
		return
	}
	g.send(c, req, limited, st, ws, rec, to)
}

// send connects to to, which ws may ask for, and carries req there.
func (g *Gateway) send(c *held, req *http.Request, limited *io.LimitedReader, st *state, ws core.Workspace, rec record, to destination) {
	up, r := g.connect(c, to.host, to.port, toward{}, st, ws)
	if up == nil {
		g.refuse(c, rec, r)
		return
	}
	defer func() { _ = up.Close() }()
	stopUp := context.AfterFunc(g.ctx, func() { _ = up.Close() })
	defer stopUp()
	if to.verified {
		upTLS, r := g.upstreamTLS(up, to.host, to.port)
		if upTLS == nil {
			g.refuse(c, rec, r)
			return
		}
		up = upTLS
	}
	_ = c.SetReadDeadline(time.Time{})
	limited.N = math.MaxInt64
	g.relay(c, c, req, up, st, ws, to, rec)
}

// route returns where an http:// URL goes for the workspace ws, and false when ws may not reach it.
func route(u *url.URL, ws core.Workspace) (destination, bool) {
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return destination{host: host}, false
		}
		port := uint16(n)
		return destination{host, port, ws.Intercepts(host, port)}, ws.Permits(host, port)
	}
	if ws.Intercepts(host, 443) {
		return destination{host, 443, true}, true
	}
	return destination{host, 80, false}, ws.Permits(host, 80)
}

// established is the answer to a CONNECT the gateway carries.
const established = "HTTP/1.1 200 Connection established\r\n\r\n"

// connect connects c's workspace ws, which may ask for host and port, to them as dial does, by to,
// and c ends when a table no longer lets it go there.
func (g *Gateway) connect(c *held, host string, port uint16, to toward, st *state, ws core.Workspace) (net.Conn, refusal) {
	up, r, refused := g.dial(host, port, &st.Rules, way{ws.Reach(host, port), ws.AddressesOf(host, port), ws.Names(host, port), to, st.HostService(ws, host, port)})
	if up == nil {
		g.ledger.Refuse(core.RefusedAddress{Workspace: ws.ID, Host: host, Port: port}, refused, g.conf.Now())
		if named(host) && !ws.NamesHost(host) {
			if u, ok := ofUnnamed[r]; ok {
				r = u
			}
		}
		return nil, r
	}
	at := up.at
	if !c.to(host, port, up.Conn, func(ws core.Workspace, admits func(reached, core.Reach, core.Addresses) bool) bool {
		// An address in the fake-IP range stays only while the table names the host.
		return ws.Permits(host, port) && admits(at, ws.Reach(host, port), ws.AddressesOf(host, port)) && (!g.conf.FakeIP.Contains(at.addr.Addr().Unmap()) || ws.Names(host, port))
	}) {
		_ = up.Close()
		return nil, refusal{http.StatusForbidden, "the workspace may no longer reach the destination"}
	}
	return up.Conn, refusal{}
}

// toward is the address a connection to a name was going to, the zero Addr for none, which is tried first
// when the name leads there. With alone, the caller has seen that it does, and no other is tried.
type toward struct {
	addr  netip.Addr
	alone bool
}

// way is how far a destination may lead, the addresses set for it, whether a table names it, the
// address of it the connection was going to, and the host service it is, the zero Addr for none.
type way struct {
	reach  core.Reach
	set    core.Addresses
	listed bool
	to     toward

	service netip.Addr
}

// reached is an address the gateway connected to, the least reach that admits it, and whether it was
// connected to as a host service.
type reached struct {
	addr    netip.AddrPort
	needs   core.Reach
	service bool
}

// connected is a connection dial made.
type connected struct {
	net.Conn
	at reached
}

// dial resolves host once, or takes the IP address it is, and connects to the first of its
// addresses that the check admits by w, trying the next admitted one when a connection fails, never
// resolving again. When w.to is among the addresses it is the one tried first, and when it is alone host is not
// resolved. It returns nil and the refusal when no admitted address answers or none is admitted,
// and with notSet the addresses that are not set for host. An
// address a limited name closes is not admitted for core.ReachPublic, nor any that is not listed while
// a limited name's addresses are not known. Where the host's addresses are followed and cannot be read, it
// neither resolves host nor keeps a connection made meanwhile.
func (g *Gateway) dial(host string, port uint16, rules *core.Rules, w way) (*connected, refusal, []netip.Addr) {
	if g.lostHost() {
		return nil, hostUnknown, nil
	}
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	defer cancel()
	var addrs []netip.Addr
	if w.to.alone {
		addrs = []netip.Addr{w.to.addr}
	} else if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = g.conf.Resolve(ctx, host); err != nil || len(addrs) == 0 {
		return nil, unresolved, nil
	}
	if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap() == w.to.addr }); i > 0 {
		addrs = slices.Concat(addrs[i:i+1], addrs[:i], addrs[i+1:])
	}
	networks, err := g.networks(rules)
	if err != nil {
		return nil, hostUnknown, nil
	}
	networks.Set, networks.Service = w.set, w.service
	if w.listed && named(host) {
		networks.FakeIP = g.conf.FakeIP
	}
	r := insideOnly
	var refused []netip.Addr
	for _, a := range addrs {
		if err := g.checkAddress(a, networks, w.reach); err != nil {
			if errors.Is(err, core.ErrNotSet) {
				refused = append(refused, a)
			}
			continue
		}
		if closed := g.limitedAt(a, port, w.reach, w.listed); closed != (refusal{}) {
			if r == insideOnly {
				r = closed
			}
			continue
		}
		dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
		up, err := g.conf.Dial(dctx, netip.AddrPortFrom(a.Unmap(), port))
		dcancel()
		if err == nil && g.lostHost() {
			_ = up.Close()
			return nil, hostUnknown, nil
		}
		if err == nil {
			needs := core.ReachPublic
			if g.checkAddress(a, networks, core.ReachPublic) != nil {
				needs = core.ReachInternal
			}
			return &connected{up, reached{netip.AddrPortFrom(a, port), needs, w.service.IsValid() && a.Unmap() == w.service}}, refusal{}, nil
		}
		r = refusal{http.StatusBadGateway, "the destination did not answer"}
	}
	if r == insideOnly && len(refused) > 0 {
		return nil, notSet, refused
	}
	return nil, r, nil
}

// tunnel copies bytes both ways until each side has ended, and returns how many went to the
// destination and how many came back. from reads the workspace's side, with what it sent after its
// request already buffered. Once one side has ended, the other is kept while it carries something.
func tunnel(c *held, from io.Reader, up net.Conn) (sent, received int64) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		sent, _ = io.Copy(up, from)
		c.halfClosed()
		closeWrite(up)
	}()
	received, _ = io.Copy(c, up)
	c.halfClosed()
	closeWrite(c)
	<-done
	return sent, received
}

// closeWrite ends c's sending side where c can, so the peer reads the end while its own side goes
// on, and closes c where it cannot.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// splitAuthority takes a CONNECT target, host:port, and returns the host lowercased and the
// port, which a CONNECT target always names.
func splitAuthority(target string) (string, uint16, bool) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return "", 0, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", 0, false
	}
	return strings.ToLower(host), uint16(p), true
}

// hostOf returns the host a request that is refused named, for its record: the URL's host in
// absolute form, else the Host header's, without its port. Never the path or the query.
func hostOf(req *http.Request) string {
	h := req.Host
	if req.URL != nil && req.URL.Host != "" {
		h = req.URL.Host
	}
	if name, _, err := net.SplitHostPort(h); err == nil {
		h = name
	}
	return strings.ToLower(h)
}

// addrOf returns the IP address of a connection's peer, unmapped from IPv6, or the zero Addr when
// it has none.
func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}
