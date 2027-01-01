package gateway

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/garamsh/sluice/internal/core"
)

const (
	// maxBody bounds a body the gateway reads to put a secret in: a larger one is refused rather
	// than carried with its placeholders in it (docs/architecture/egress.md).
	maxBody = 1 << 20
	// maxResponseHeader bounds the status lines and headers of the answers to one request the
	// gateway reads, to find the final status it records.
	maxResponseHeader = 1 << 20
)

// hopByHop are the headers that concern one connection and not the request, which a proxy does not
// carry on (RFC 9110 §7.6.1), with the ones a request names in its Connection header.
var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Authenticate", "TE", "Upgrade"}

// destination is where the gateway sends one request: the host and port it checked, and whether
// the connection is TLS that verified the host's certificate.
type destination struct {
	host     string
	port     uint16
	verified bool
}

// unbound refuses a request whose secret a table took away, or changed, since the request's
// connection was made.
var unbound = refusal{http.StatusForbidden, "the workspace no longer binds a secret the request carries the placeholder of, or binds it otherwise"}

// full refuses a request the gateway puts a secret in the body of when its workspace may not have
// that body held.
var full = refusal{http.StatusTooManyRequests, "the workspace's requests hold as many bytes of bodies as they may"}

// relay carries req to up and the answer back to w, unchanged, putting in each secret the
// workspace binds where it may be put (mvmd ADR 0081 item 7, mvmd ADR 0083 item 5, sluice ADR 0002). It refuses req instead,
// and forwards none of it, when req carries a bound placeholder that cannot be put in, and records
// the request either way. A request that carries a DPoP proof is sent by relayProved, which may
// send it once more over a second connection. h is the connection w answers.
func (g *Gateway) relay(w io.Writer, h *held, req *http.Request, up net.Conn, st *state, ws core.Workspace, to destination, rec record) {
	var body *llmBody
	defer func() {
		if body != nil {
			body.free()
		}
	}()
	read := func() (*llmBody, error) {
		var err error
		body, err = g.readHeld(w, h, req)
		return body, err
	}
	put, proof, r := prepare(req, ws.Bindings, to, read, g.unread, func(b core.Binding) (putIn, refusal) { return g.value(ws, b, to) },
		func(bs []core.Binding) bool { return g.binds(h, ws, bs...) })
	if r == full {
		body.free()
		g.limited(rec, r.reason)
		// The rest is read and dropped, since a client that still sends it may miss the answer.
		_ = h.SetReadDeadline(time.Now().Add(g.conf.LLMBodyTimeout))
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, maxBody))
		answerRefusal(w, r)
		return
	}
	if r.status != 0 {
		g.refuse(w, rec, r)
		return
	}
	answer := &answerWriter{w: w, first: func() {
		for _, name := range put {
			u := core.Use{Workspace: ws.ID, Secret: secretOf(ws.Bindings, name)}
			g.ledger.Use(u, to.host, g.conf.Now())
			g.metrics.SecretUse(u, to.host)
		}
		g.metrics.Connection(rec.workspace, rec.via, "forwarded")
		if body != nil {
			body.freeSent()
		}
	}}
	req.Close = true // one request a connection upstream, so the answer ends where the connection does
	var status int
	var answered bool
	var err error
	if proof == nil {
		if body == nil && req.Body != nil && req.Body != http.NoBody {
			req.Body = &bodyOf{ReadCloser: req.Body, h: h}
		}
		go h.sendOn(req, up)
		status, answered, err = relayAnswer(answer, bufio.NewReaderSize(up, 64<<10))
	} else {
		status, answered, err, r = g.relayProved(answer, h, req, body, up, proof, func() (net.Conn, refusal) { return g.dialTLS(h, to.host, to.port, st, ws) })
		if r.status != 0 {
			g.refuse(w, rec, r)
			return
		}
	}
	if !answered && h.hasLeft() {
		g.refuse(w, rec, refusal{http.StatusBadRequest, "the workspace closed the connection before the answer came"})
		return
	}
	if !answered {
		g.refuse(w, rec, refusal{http.StatusBadGateway, "the destination did not answer the request"})
		return
	}
	attrs := append(rec.attrs(), "outcome", "forwarded", "status", status, "secrets", put)
	if err != nil {
		g.conf.Log.Warn("egress request", append(attrs, "reason", "the answer ended early")...)
		return
	}
	g.conf.Log.Info("egress request", attrs...)
}

// answerWriter carries the answers to one request to the workspace, and calls first before the
// first byte of them: a request is counted by the time the workspace reads its answer, however long
// the destination then keeps its connection open.
type answerWriter struct {
	w     io.Writer
	first func()
}

func (a *answerWriter) Write(p []byte) (int, error) {
	if a.first != nil && len(p) != 0 {
		a.first()
		a.first = nil
	}
	return a.w.Write(p)
}

// prepare puts in req each secret of bs it may, and returns the secrets it put in, by name, or the
// refusal of req. It searches req's header names and values, its path and its query, and its body
// when it reads it, which it does only when a secret that may be put in the body applies to to.
// A placeholder found anywhere whose secret is not allowed for to, or for req's path (sluice ADR
// 0002), or with no verified TLS to it, refuses req, so none of its secrets is put in. One whose secret applies is put in the header values, and in the query and the body
// only for a secret that turned them on; the path is never changed. A secret that names a header is
// put in that header alone: a request that carries its placeholder anywhere else it searches, or
// whose header is not the scheme and the placeholder alone, or is sent twice, is refused. No body
// is read for such a secret, so one it does not read for another secret goes on as it was sent
// (sluice ADR 0036). value gives what is put in
// for a secret, or the refusal when it cannot be had, and bound reports, once the body is read and
// every value is had, whether the workspace still binds the secrets it puts in. A broker secret's token goes in the header
// its token broker names, whose whole value it replaces, and nowhere else: a request whose
// placeholder of it is not in that header is refused (sluice ADR 0008); for a token the broker
// bound to a proof key prepare returns what proves it, which relay signs the DPoP proof with, and
// a request with two such tokens is refused, since a request carries one proof (sluice ADR 0014);
// and a broker's User-Agent comment is appended to the request's User-Agent (sluice ADR 0015). read
// has the gateway hold the body, which the caller frees, and unread is the refusal of one it could
// not read; a body the workspace may not have held is full.
func prepare(req *http.Request, bs []core.Binding, to destination, read func() (*llmBody, error), unread func(error) refusal, value func(core.Binding) (putIn, refusal), bound func([]core.Binding) bool) ([]string, *proofPlan, refusal) {
	if req.Header.Get("Upgrade") != "" {
		return nil, nil, refusal{http.StatusNotImplemented, "the gateway does not carry a request to change protocol"}
	}
	for _, f := range req.Header.Values("Connection") {
		for name := range strings.SplitSeq(f, ",") {
			req.Header.Del(strings.TrimSpace(name))
		}
	}
	for _, h := range hopByHop {
		req.Header.Del(h)
	}
	path := rawPath(req.RequestURI)
	if len(bs) == 0 {
		keep(req, path)
		return nil, nil, refusal{}
	}
	if len(req.Trailer) != 0 {
		return nil, nil, refusal{http.StatusNotImplemented, "the gateway does not carry a request with trailers from a workspace that binds a secret"}
	}

	applies := func(b core.Binding) bool { return to.verified && b.Allows(to.host, to.port) && b.AllowsPath(path) }
	var held *llmBody
	var body []byte
	readBody := false
	for _, b := range bs {
		readBody = readBody || b.Body && applies(b)
	}
	if readBody && req.Body != nil && req.Body != http.NoBody {
		if enc := req.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			return nil, nil, refusal{http.StatusUnsupportedMediaType, "the gateway does not put a secret in a body with a Content-Encoding"}
		}
		var err error
		held, err = read()
		switch {
		case errors.Is(err, errBodyTooLarge):
			return nil, nil, refusal{http.StatusRequestEntityTooLarge, fmt.Sprintf("the gateway puts a secret in a body of at most %d bytes", maxBody)}
		case errors.Is(err, errBodiesFull):
			return nil, nil, full
		case err != nil:
			return nil, nil, unread(err)
		}
		body = held.b
	}

	var headers, query, inBody, set []string
	var put []string
	var used []core.Binding
	var prover core.Prover
	var comments []string
	for _, b := range bs {
		inHeader := headerHolds(req.Header, b.Placeholder)
		inQuery := strings.Contains(req.URL.RawQuery, b.Placeholder)
		found := inHeader || inQuery || strings.Contains(path, b.Placeholder) || bytes.Contains(body, []byte(b.Placeholder))
		// An undeclared trailer shows only once the body is read.
		found = found || b.Header != nil && headerHolds(req.Trailer, b.Placeholder)
		switch {
		case !found:
			continue
		case !b.Allows(to.host, to.port):
			return nil, nil, refusal{http.StatusForbidden, "the request carries a placeholder whose secret is not allowed for its host"}
		case !b.AllowsPath(path):
			return nil, nil, refusal{http.StatusForbidden, "the request carries a placeholder whose secret is not allowed for its path"}
		case !to.verified:
			return nil, nil, refusal{http.StatusForbidden, "the request carries a placeholder with no verified TLS to its host"}
		}
		if b.Header != nil && !inHeaderAlone(req, path, body, b) {
			return nil, nil, refusal{http.StatusForbidden, "the request carries the placeholder of " + b.Secret.String() + " other than as the whole value of the header " + b.Header.Name + ", sent once" + afterScheme(b.Header.Scheme)}
		}
		needs := inHeader || b.Query && inQuery || b.Body && bytes.Contains(body, []byte(b.Placeholder))
		if !needs {
			continue
		}
		used = append(used, b)
		in, r := value(b)
		if r.status != 0 {
			return nil, nil, r
		}
		if !slices.Contains(put, b.Secret.String()) {
			put = append(put, b.Secret.String())
		}
		if in.header != "" {
			// A secret's own header holds the placeholder, as inHeaderAlone found.
			if b.Header == nil && !slices.ContainsFunc(req.Header.Values(in.header), func(v string) bool { return strings.Contains(v, b.Placeholder) }) {
				return nil, nil, refusal{http.StatusForbidden, "the request carries the placeholder of " + b.Secret.String() + " outside the header " + in.header + ", the one its token broker puts the token in"}
			}
			set = append(set, in.header, in.value)
			if in.proof != nil {
				if prover != nil && prover != in.proof {
					return nil, nil, refusal{http.StatusBadGateway, "the request carries two tokens bound to proof keys, and a request carries one DPoP proof"}
				}
				prover = in.proof
			}
			if in.userAgent != "" && !slices.Contains(comments, in.userAgent) {
				comments = append(comments, in.userAgent)
			}
			continue
		}
		v := in.value
		headers = append(headers, b.Placeholder, v)
		if b.Query {
			query = append(query, b.Placeholder, url.QueryEscape(v))
		}
		if b.Body {
			inBody = append(inBody, b.Placeholder, v)
		}
	}

	if len(used) != 0 && !bound(used) {
		return nil, nil, unbound
	}
	if len(headers) != 0 {
		rep := strings.NewReplacer(headers...)
		for name, vs := range req.Header {
			for i, v := range vs {
				vs[i] = rep.Replace(v)
			}
			req.Header[name] = vs
		}
	}
	for i := 0; i+1 < len(set); i += 2 {
		req.Header.Set(set[i], set[i+1])
	}
	if len(comments) != 0 {
		ua := strings.TrimSpace(req.Header.Get("User-Agent"))
		for _, c := range comments {
			ua = strings.TrimPrefix(ua+" ("+c+")", " ")
		}
		req.Header.Set("User-Agent", ua)
	}
	if len(query) != 0 {
		req.URL.RawQuery = strings.NewReplacer(query...).Replace(req.URL.RawQuery)
	}
	if held != nil {
		if len(inBody) != 0 && !held.replace(inBody) {
			return nil, nil, full
		}
		held.putIn(req)
	}
	keep(req, path)
	if prover == nil {
		return put, nil, refusal{}
	}
	uri, origin := targetURI(to, path)
	return put, &proofPlan{prover: prover, uri: uri, origin: origin, bound: func() bool { return bound(used) }}, refusal{}
}

// inHeaderAlone reports whether req carries the placeholder of b, which names a header, nowhere but
// as the whole of that header: one value of it, b's scheme, a space and the placeholder, or the
// placeholder alone with no scheme. path and body are req's.
func inHeaderAlone(req *http.Request, path string, body []byte, b core.Binding) bool {
	p := b.Placeholder
	want := p
	if b.Header.Scheme != "" {
		want = b.Header.Scheme + " " + p
	}
	vs := req.Header.Values(b.Header.Name)
	if len(vs) != 1 || vs[0] != want {
		return false
	}
	others := req.Header.Clone()
	others.Del(b.Header.Name)
	return !headerHolds(others, p) && !headerHolds(req.Trailer, p) && !strings.Contains(path, p) &&
		!strings.Contains(req.URL.RawQuery, p) && !bytes.Contains(body, []byte(p))
}

// afterScheme says, in a refusal, what precedes the placeholder in a header of scheme.
func afterScheme(scheme string) string {
	if scheme == "" {
		return ""
	}
	return ", after " + scheme + " and one space"
}

// headerHolds reports whether a header name or value of h holds p.
func headerHolds(h http.Header, p string) bool {
	for name, vs := range h {
		if strings.Contains(name, p) {
			return true
		}
		for _, v := range vs {
			if strings.Contains(v, p) {
				return true
			}
		}
	}
	return false
}

// keep makes req write its path as the workspace sent it, and no User-Agent it did not send, so
// the gateway changes nothing in a request but what it puts in and the headers of one connection.
func keep(req *http.Request, path string) {
	if !strings.HasPrefix(path, "//") {
		req.URL.Opaque = path
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = []string{""}
	}
}

// rawPath returns the path of a request target as it was sent: an origin form's up to its query,
// an absolute form's after its authority, "/" when it names none, and "*" as it is.
func rawPath(target string) string {
	if target == "*" {
		return target
	}
	if !strings.HasPrefix(target, "/") {
		if _, rest, ok := strings.Cut(target, "://"); ok {
			target = rest
		}
		i := strings.IndexAny(target, "/?")
		if i < 0 {
			return "/"
		}
		target = target[i:]
	}
	p, _, _ := strings.Cut(target, "?")
	if p == "" {
		return "/"
	}
	return p
}

// targetURI returns the URI of a request to to at path, over the TLS a token is put in on, with no
// query, the htu of its DPoP proof (RFC 9449 section 4.2), and its origin, which a DPoP nonce is
// kept for.
func targetURI(to destination, path string) (uri, origin string) {
	authority := to.host
	if to.port != 443 {
		authority = net.JoinHostPort(to.host, strconv.Itoa(int(to.port)))
	} else if strings.Contains(to.host, ":") {
		authority = "[" + to.host + "]"
	}
	return "https://" + authority + path, "https://" + authority
}

// continueBody answers a request that waits for an interim answer before it sends its body with
// 100 Continue, and drops its Expect, so the gateway can read the body before it sends the request.
func continueBody(w io.Writer, req *http.Request) error {
	if !strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		return nil
	}
	req.Header.Del("Expect")
	_, err := io.WriteString(w, "HTTP/1.1 100 Continue\r\n\r\n")
	return err
}

// putIn is what is put in for a secret: value in place of each occurrence of its placeholder, or,
// when header is set, value as the whole of that header, which must hold the placeholder. proof,
// when set, signs the DPoP proof of the request, and userAgent, when set, is the comment appended to
// the request's User-Agent.
type putIn struct {
	value     string
	header    string
	proof     core.Prover
	userAgent string
}

// relayAnswer copies the answers to one request from up to w unchanged, and returns the status of
// the final one, whether any byte of an answer reached w, and an error when the answers could not
// be read whole. Interim answers (1xx but 101) are copied and passed over.
func relayAnswer(w io.Writer, up *bufio.Reader) (status int, answered bool, err error) {
	status, answered, _, err = relayHead(w, up)
	if err != nil {
		return status, answered, err
	}
	_, err = io.Copy(w, up)
	return status, answered, err
}

// relayHead copies from up to w the interim answers to one request and the status line and header
// of the final one, unchanged, and returns its status and its header fields, whether any byte of an
// answer reached w, and an error when they could not be read whole.
func relayHead(w io.Writer, up *bufio.Reader) (status int, answered bool, header http.Header, err error) {
	read := 0
	for {
		line, err := up.ReadSlice('\n')
		if err != nil {
			return 0, answered, nil, err
		}
		_, code, ok := strings.Cut(string(line), " ")
		if !ok || len(code) < 3 {
			return 0, answered, nil, errors.New("the answer's status line is not HTTP")
		}
		status, err = strconv.Atoi(code[:3])
		if err != nil {
			return 0, answered, nil, errors.New("the answer's status line is not HTTP")
		}
		answered = true
		if _, err := w.Write(line); err != nil {
			return status, true, nil, err
		}
		header = http.Header{}
		for {
			line, err := up.ReadSlice('\n')
			if err != nil {
				return status, true, header, err
			}
			if read += len(line); read > maxResponseHeader {
				return status, true, header, errors.New("the answer's headers are too long")
			}
			if _, err := w.Write(line); err != nil {
				return status, true, header, err
			}
			field := bytes.TrimRight(line, "\r\n")
			if len(field) == 0 {
				break
			}
			if name, value, ok := strings.Cut(string(field), ":"); ok {
				header.Add(name, strings.TrimSpace(value))
			}
		}
		if status >= 200 || status == http.StatusSwitchingProtocols {
			return status, true, header, nil
		}
	}
}

// value returns what is put in for b, which ws binds, in a request to to, as the inside decides it
// (core.Secrets.PutIn). It refuses with 503 a secret whose value the gateway lacks, naming it and
// why, with 502 one whose token cannot be obtained, naming the secret and the issuer's reason, and
// with 403 a broker secret whose token the broker issued for other hosts: the token goes only where
// both the broker and the workspace allow, and the request is never sent without it.
func (g *Gateway) value(ws core.Workspace, b core.Binding, to destination) (putIn, refusal) {
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	defer cancel()
	p, no := g.secrets.PutIn(ctx, ws, b, to.host, to.port, g.conf.Now())
	if no != nil {
		status := http.StatusServiceUnavailable
		switch no.Problem {
		case core.Unobtained:
			status = http.StatusBadGateway
		case core.NotForHost:
			status = http.StatusForbidden
		}
		return putIn{}, refusal{status, no.Reason}
	}
	return putIn{value: p.Value, header: p.Header, proof: p.Proof, userAgent: p.UserAgent}, refusal{}
}

// secretOf returns the secret of bs that name, a SecretRef's String, names.
func secretOf(bs []core.Binding, name string) core.SecretRef {
	for _, b := range bs {
		if b.Secret.String() == name {
			return b.Secret
		}
	}
	return core.SecretRef{}
}
