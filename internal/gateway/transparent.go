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
	"strings"
	"time"
)

// The transparent listeners take a workspace's TCP ports 80 and 443 that the host's firewall sends
// to the gateway, so a program that ignores the proxy variables still leaves through it (sluice ADR
// 0003, mvmd ADR 0118 item 7). A connection's workspace is its source address, as at the proxy
// listener; its destination is the name the connection itself gives, the Host header on port 80
// and the TLS server name on port 443, never the address the program connected to.

// serveHTTP answers one connection of the transparent HTTP listener: one request in origin form,
// whose Host names its destination on port 80. It goes where the proxy sends the same request in
// absolute form, http://Host/path, so a bound secret's host gets it over verified TLS with the
// secret put in, and another of the workspace's hosts gets it as plain HTTP.
func (g *Gateway) serveHTTP(c net.Conn) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(g.ctx, func() { _ = c.Close() })
	defer stop()

	rec := record{source: addrOf(c.RemoteAddr()), via: "http"}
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
	if !ok || port != 80 {
		g.refuse(c, rec, refusal{http.StatusBadRequest, "the request's Host does not name a host on port 80"})
		return
	}
	req.URL.Scheme, req.URL.Host = "http", host
	g.forward(c, req, limited, st, ws, rec)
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
// may not reach, or no name, closes the connection, since no HTTP answer can be given before TLS.
// To a destination the workspace's CA was made for, the gateway opens TLS inside as it does inside a
// CONNECT; to another, it carries the ClientHello and what follows unread.
func (g *Gateway) serveTLS(c net.Conn) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(g.ctx, func() { _ = c.Close() })
	defer stop()

	rec := record{source: addrOf(c.RemoteAddr()), via: "tls", method: "TLS", port: 443}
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
	if host == "" {
		g.drop(rec, "the TLS ClientHello names no server")
		return
	}
	if !ws.Permits(host, 443) {
		g.drop(rec, "the destination is not one of the workspace's hosts")
		return
	}
	up, r := g.connect(host, 443, &st.Rules, ws.Reach(host, 443))
	if up == nil {
		g.drop(rec, r.reason)
		return
	}
	defer func() { _ = up.Close() }()
	stopUp := context.AfterFunc(g.ctx, func() { _ = up.Close() })
	defer stopUp()

	_ = c.SetReadDeadline(time.Time{})
	from := io.MultiReader(bytes.NewReader(hello), c)
	if a := st.authorities[ws.ID]; a != nil && a.Covers(host, 443) {
		g.intercept(&bufferedConn{Conn: c, r: from}, up, ws, a, rec, true, &st.Rules)
		return
	}
	sent, received := tunnel(c, from, up)
	g.conf.Log.Info("egress tunnel", append(rec.attrs(), "outcome", "carried", "bytesSent", sent, "bytesReceived", received)...)
	g.metrics.Connection(rec.workspace, rec.via, "carried")
}

// drop records a transparent TLS connection the gateway closes unanswered, and why.
func (g *Gateway) drop(rec record, reason string) {
	g.conf.Log.Warn("egress refused", append(rec.attrs(), "outcome", "refused", "reason", reason)...)
	g.metrics.Connection(rec.workspace, rec.via, "refused")
}
