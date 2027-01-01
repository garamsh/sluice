package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/garamsh/sluice/internal/core"
)

// The transparent listeners take a workspace's TCP ports 80 and 443 that the host's firewall sends
// to the gateway, so a program that ignores the proxy variables still leaves through it (sluice ADR
// 0003, mvmd ADR 0118 item 7). A connection's workspace is its source address, as at the proxy
// listener; its destination is the name the connection itself gives, the Host header on port 80
// and the TLS server name on port 443, not the address the program connected to. That address is the
// destination when the workspace's hosts name it, or the workspace is on the internet (sluice ADR
// 0020, 0029): on 80 and 443 when the connection gives no name, and on the other ports always. There
// it also tells the name the gateway answered it for. It passes the address check as a resolved
// address does.

// goingTo returns where the redirected connection c was going, when ws may ask for that address, or
// the reason it goes nowhere.
func (g *Gateway) goingTo(c net.Conn, ws core.Workspace) (host string, port uint16, reason string) {
	dst, err := g.conf.OriginalDst(c)
	if err != nil {
		return "", 0, "the connection's original destination could not be read"
	}
	host, port = dst.Addr().Unmap().String(), dst.Port()
	if !ws.Permits(host, port) {
		return host, port, "the workspace may not reach the connection's original destination"
	}
	return host, port, ""
}

// maxNamesAsked is the most names goingByName looks up for one connection, the first of
// core.Answered.Names.
const maxNamesAsked = 16

// goingByName returns the name of ws's hosts whose address the redirected connection c was going to, as
// the gateway answered it to ws over DNS, and how to connect to it with its port. The name is "" when ws's
// hosts name the address itself or no name of theirs fits it on that port. A name that fits alone leads
// where it is now. Where ws was answered the address for others too, on any port, or is on the internet,
// whose other names are not remembered, one that still leads to the address is meant, and the connection
// goes to that address and no other: which name the program looked up cannot be told, and one that moved
// would take a connection meant for another (sluice ADR 0029, 0030). limited is why ws may have no more
// names looked up now, for which the connection goes nowhere.
func (g *Gateway) goingByName(c net.Conn, ws core.Workspace) (name string, port uint16, to toward, limited string) {
	dst, err := g.conf.OriginalDst(c)
	if err != nil || ws.Names(dst.Addr().Unmap().String(), dst.Port()) {
		return "", 0, toward{}, ""
	}
	to.addr = dst.Addr().Unmap()
	names, alone := g.answered.Names(ws, to.addr, dst.Port())
	if alone && !ws.Internet {
		return names[0], dst.Port(), to, ""
	}
	to.alone = true
	names = names[:min(len(names), maxNamesAsked)]
	done, limited := g.holding.query(ws.ID, len(names))
	if limited != "" {
		return "", dst.Port(), to, limited
	}
	defer done()
	return g.leadingTo(names, to.addr), dst.Port(), to, ""
}

// leadingTo returns the first of names that resolves to a now, among other addresses or alone, and ""
// when none does. It looks them up at once, so that one whose DNS is slow delays the others no longer
// than dialTimeout.
func (g *Gateway) leadingTo(names []string, a netip.Addr) string {
	ctx, cancel := context.WithTimeout(g.ctx, dialTimeout)
	defer cancel()
	leads := make([]bool, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			addrs, err := g.conf.Resolve(ctx, name)
			leads[i] = err == nil && slices.ContainsFunc(addrs, func(b netip.Addr) bool { return b.Unmap() == a })
		})
	}
	wg.Wait()
	if i := slices.Index(leads, true); i >= 0 {
		return names[i]
	}
	return ""
}

// namesAddressOf reports whether ws's hosts name the address and port the redirected connection c was
// going to.
func (g *Gateway) namesAddressOf(c net.Conn, ws core.Workspace) bool {
	dst, err := g.conf.OriginalDst(c)
	return err == nil && ws.Names(dst.Addr().Unmap().String(), dst.Port())
}

// serveHTTP answers one connection of the transparent HTTP listener: one request in origin form,
// whose Host names its destination on port 80. It goes where the proxy sends the same request in
// absolute form, http://Host/path, so a bound secret's host gets it over verified TLS with the
// secret put in, and another of the workspace's hosts gets it as plain HTTP.
func (g *Gateway) serveHTTP(c *held) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(g.ctx, func() { _ = c.Close() })
	defer stop()

	rec := record{source: c.source, via: "http"}
	_ = c.SetReadDeadline(time.Now().Add(requestTimeout))
	limited := &io.LimitedReader{R: c, N: maxRequestHeader}
	req, err := http.ReadRequest(bufio.NewReader(limited))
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
	ws, reason, ok := st.workspaceOf(rec.source, nil)
	if !ok {
		rec.host = hostOf(req)
		g.refuse(c, rec, refusal{http.StatusForbidden, reason})
		return
	}
	rec.workspace = ws.ID
	if req.Method == http.MethodConnect || req.URL.Host != "" {
		rec.host = hostOf(req)
		g.refuse(c, rec, refusal{http.StatusBadRequest, "a request on port 80 names its path alone and its host in Host"})
		return
	}
	host, port, ok := authority(req.Host, 80)
	rec.host = host
	if !named(host) && (ws.Internet || g.namesAddressOf(c.Conn, ws)) {
		var reason string
		if rec.host, rec.port, reason = g.goingTo(c.Conn, ws); reason != "" {
			g.refuse(c, rec, refusal{http.StatusForbidden, reason})
			return
		}
		req.URL.Scheme, req.URL.Host = "http", urlHost(rec.host)
		to := destination{rec.host, rec.port, ws.Intercepts(rec.host, rec.port)}
		if rec.port == 80 {
			// As the URL with no port that the proxy takes: 443 where a bound secret goes there.
			to, _ = route(req.URL, ws)
			rec.port = to.port
		}
		if to.verified && !(ok && g.goingToHost(c.Conn, host, port)) {
			g.refuse(c, rec, misdirected)
			return
		}
		g.send(c, req, limited, st, ws, rec, to)
		return
	}
	if !ok || port != 80 {
		g.refuse(c, rec, refusal{http.StatusBadRequest, "the request's Host does not name a host on port 80"})
		return
	}
	req.URL.Scheme, req.URL.Host = "http", urlHost(host)
	// An address in Host gets a secret only when the connection was going there.
	if to, permitted := route(req.URL, ws); permitted && to.verified && !named(host) && !g.goingToHost(c.Conn, host, port) {
		rec.port = to.port
		g.refuse(c, rec, misdirected)
		return
	}
	g.forward(c, req, limited, st, ws, rec)
}

// misdirected is the refusal of a request whose Host is not the address its connection was going to,
// where the gateway would open TLS (sluice ADR 0037).
var misdirected = refusal{http.StatusMisdirectedRequest, "the request's Host is not the address and port the connection was going to"}

// goingToHost reports whether the redirected connection c was going to host, an IP address, and port.
func (g *Gateway) goingToHost(c net.Conn, host string, port uint16) bool {
	dst, err := g.conf.OriginalDst(c)
	a, perr := netip.ParseAddr(host)
	return err == nil && perr == nil && a.Unmap() == dst.Addr().Unmap() && port == dst.Port()
}

// urlHost returns host as a URL holds it: an IPv6 address in brackets.
func urlHost(host string) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		return "[" + host + "]"
	}
	return host
}

// named reports whether host is a name, and not empty or an IP address.
func named(host string) bool {
	_, err := netip.ParseAddr(host)
	return host != "" && err != nil
}

// errHelloRead stops a handshake once the ClientHello is read.
var errHelloRead = errors.New("the ClientHello is read")

// helloConn is the workspace's connection as the TLS server that reads its ClientHello sees it: it
// keeps every byte it reads, and writes nothing, so the alert that ends that handshake never reaches
// the workspace.
type helloConn struct {
	net.Conn
	read bytes.Buffer
}

func (h *helloConn) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	h.read.Write(p[:n])
	return n, err
}

func (h *helloConn) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// readHello reads c's ClientHello and returns the server name it asks for, lowercased, and every
// byte read of c, which the gateway sends on as they came.
func readHello(ctx context.Context, c net.Conn) (string, []byte) {
	h := &helloConn{Conn: c}
	var name string
	s := tls.Server(h, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		name = hello.ServerName
		return nil, errHelloRead
	}})
	_ = s.HandshakeContext(ctx)
	return strings.ToLower(name), h.read.Bytes()
}

// serveTLS answers one connection of the transparent TLS listener. Its ClientHello's server name
// is its destination on port 443, admitted as the proxy admits CONNECT name:443: one the workspace
// may not reach closes the connection, since no HTTP answer can be given before TLS, and so does no
// name, unless the workspace is on the internet or its hosts name the address.
// To a destination the workspace's CA was made for, the gateway opens TLS inside as it does inside a
// CONNECT; to another, it carries the ClientHello and what follows unread.
func (g *Gateway) serveTLS(c *held) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(g.ctx, func() { _ = c.Close() })
	defer stop()

	rec := record{source: c.source, via: "tls", method: "TLS", port: 443}
	_ = c.SetReadDeadline(time.Now().Add(requestTimeout))
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	host, hello := readHello(ctx, c)
	cancel()
	rec.host = host
	st := g.state.Load()
	if st == nil {
		g.drop(rec, "the gateway holds no table")
		return
	}
	ws, reason, ok := st.workspaceOf(rec.source, nil)
	if !ok {
		g.drop(rec, reason)
		return
	}
	rec.workspace = ws.ID
	switch {
	case len(hello) != 0 && !named(host) && (ws.Internet || g.namesAddressOf(c.Conn, ws)):
		if rec.host, rec.port, reason = g.goingTo(c.Conn, ws); reason != "" {
			g.drop(rec, reason)
			return
		}
	case host == "":
		g.drop(rec, "the TLS ClientHello names no server")
		return
	case !ws.Permits(host, 443):
		g.drop(rec, "the destination is not one of the workspace's hosts")
		return
	}
	g.carry(c, hello, toward{}, st, ws, rec)
}

// serveTCP answers one connection of the transparent TCP listener. It carries it to where it was going:
// an address the workspace's hosts name, a name of theirs the gateway answered the address for, or any
// for a workspace on the internet. It closes any other.
func (g *Gateway) serveTCP(c *held) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(g.ctx, func() { _ = c.Close() })
	defer stop()

	rec := record{source: c.source, via: "tcp", method: "TCP"}
	st := g.state.Load()
	if st == nil {
		g.drop(rec, "the gateway holds no table")
		return
	}
	ws, reason, ok := st.workspaceOf(rec.source, nil)
	if !ok {
		g.drop(rec, reason)
		return
	}
	rec.workspace = ws.ID
	if g.lostHost() {
		g.drop(rec, hostUnknown.reason)
		return
	}
	name, port, to, limited := g.goingByName(c.Conn, ws)
	if limited != "" {
		rec.host, rec.port = to.addr.String(), port
		g.limited(rec, limited)
		return
	}
	if name != "" {
		rec.host, rec.port = name, port
		g.carry(c, nil, to, st, ws, rec)
		return
	}
	if rec.host, rec.port, reason = g.goingTo(c.Conn, ws); reason != "" {
		g.drop(rec, reason)
		return
	}
	g.carry(c, nil, toward{}, st, ws, rec)
}

// carry connects c to rec's host and port, which ws may ask for, by to,
// and carries read, what was read of c, and what follows. To a destination of ws's hosts its CA was made for it opens TLS inside.
func (g *Gateway) carry(c *held, read []byte, to toward, st *state, ws core.Workspace, rec record) {
	up, r := g.connect(c, rec.host, rec.port, to, st, ws)
	if up == nil {
		g.drop(rec, r.reason)
		return
	}
	defer func() { _ = up.Close() }()
	stopUp := context.AfterFunc(g.ctx, func() { _ = up.Close() })
	defer stopUp()

	_ = c.SetReadDeadline(time.Time{})
	from := io.MultiReader(bytes.NewReader(read), c)
	if a := st.authorities[ws.ID]; a != nil && a.Covers(rec.host, rec.port) && ws.Names(rec.host, rec.port) {
		g.intercept(&bufferedConn{Conn: c, r: from}, c, up, st, ws, a, rec, true)
		return
	}
	sent, received := tunnel(c, from, up)
	g.conf.Log.Info("egress tunnel", append(rec.attrs(), "outcome", "carried", "bytesSent", sent, "bytesReceived", received)...)
	g.metrics.Connection(rec.workspace, rec.via, "carried")
}

// drop records a transparent TLS or TCP connection the gateway closes unanswered, and why.
func (g *Gateway) drop(rec record, reason string) {
	g.conf.Log.Warn("egress refused", append(rec.attrs(), "outcome", "refused", "reason", reason)...)
	g.metrics.Connection(rec.workspace, rec.via, "refused")
}
