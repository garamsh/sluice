package gateway

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/garamsh/sluice/internal/core"
)

// maxNonce bounds a DPoP-Nonce the gateway keeps, and maxNonceOrigins the origins it keeps one for:
// past it the gateway forgets them all and learns each again from its next answer.
const (
	maxNonce        = 1024
	maxNonceOrigins = 4096
)

// proofPlan is what a request whose token is bound to a proof key needs to be proved: the prover,
// the request's URI with no query, its proof's htu, its origin, which a nonce is kept for, and
// whether the workspace still binds the secrets put in it.
type proofPlan struct {
	prover core.Prover
	uri    string
	origin string
	bound  func() bool
}

// nonces holds in memory the latest DPoP-Nonce each origin answered (RFC 9449 section 9).
type nonces struct {
	mu sync.Mutex
	m  map[string]string
}

func (n *nonces) get(origin string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.m[origin]
}

func (n *nonces) put(origin, nonce string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil || len(n.m) >= maxNonceOrigins {
		n.m = map[string]string{}
	}
	n.m[origin] = nonce
}

// nonceOf returns the DPoP-Nonce of an answer's header, "" when it has none or one that is not
// 1*NQCHAR of at most maxNonce bytes (RFC 9449 section 8.1).
func nonceOf(h http.Header) string {
	n := h.Get("DPoP-Nonce")
	if len(n) > maxNonce || strings.ContainsFunc(n, func(c rune) bool { return c < 0x21 || c > 0x7e || c == '"' || c == '\\' }) {
		return ""
	}
	return n
}

// asksForNonce reports whether an answer asks for its request again with a DPoP proof that holds
// the nonce it names: a 401 whose WWW-Authenticate holds the error use_dpop_nonce, or a 400, each
// with a DPoP-Nonce (RFC 9449 sections 8 and 9).
func asksForNonce(status int, h http.Header) bool {
	if nonceOf(h) == "" {
		return false
	}
	return status == http.StatusBadRequest ||
		status == http.StatusUnauthorized && strings.Contains(strings.Join(h.Values("WWW-Authenticate"), ","), "use_dpop_nonce")
}

// holdBody reads req's body, up to maxBody, so the request can be sent twice, and reports whether
// it can be: a larger body is left to be read once, the part read first. w takes the interim
// answer to a request that waits for one before it sends its body.
func holdBody(w io.Writer, req *http.Request) ([]byte, bool, refusal) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, true, refusal{}
	}
	if continueBody(w, req) != nil {
		return nil, false, refusal{http.StatusBadRequest, "the request's body could not be read"}
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil {
		return nil, false, refusal{http.StatusBadRequest, "the request's body could not be read"}
	}
	if len(body) > maxBody {
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), req.Body))
		return nil, false, refusal{}
	}
	return body, true, refusal{}
}

// relayProved sends req to up with a DPoP proof that p's prover signs at the gateway's clock and
// that holds the latest nonce its origin answered, and copies the answer to w. An answer that asks
// for a nonce is not copied: the request is sent once more, over a connection redial opens, with a
// proof that holds it, when its body could be held (sluice ADR 0014). It keeps the nonce of every
// answer. It returns what relayAnswer does, or the refusal of a request it could not send.
func (g *Gateway) relayProved(w *answerWriter, req *http.Request, up net.Conn, p *proofPlan, redial func() (net.Conn, refusal)) (int, bool, error, refusal) {
	body, replayable, r := holdBody(w.w, req) // the gateway's own interim answer is none of the destination's
	if r.status != 0 {
		return 0, false, nil, r
	}
	for retried := false; ; retried = true {
		proof, err := p.prover.Prove(req.Method, p.uri, g.nonces.get(p.origin), g.conf.Now())
		if err != nil {
			return 0, false, nil, refusal{http.StatusBadGateway, "the gateway could not sign the proof of its token's key"}
		}
		// The body was read since the token was put in, or the request was sent once already.
		if !p.bound() {
			return 0, false, nil, unbound
		}
		send := req.WithContext(req.Context())
		send.Header = req.Header.Clone()
		send.Header.Set("DPoP", proof)
		if replayable && body != nil {
			send.Body, send.ContentLength, send.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
			send.Header.Del("Content-Length")
		}
		go func() { _ = send.Write(up) }()
		br := bufio.NewReaderSize(up, 64<<10)
		var head bytes.Buffer
		status, answered, h, err := relayHead(&head, br)
		if n := nonceOf(h); n != "" {
			g.nonces.put(p.origin, n)
		}
		if err == nil && !retried && replayable && asksForNonce(status, h) {
			_ = up.Close()
			next, r := redial()
			if next == nil {
				return 0, false, nil, r
			}
			defer func() { _ = next.Close() }()
			stop := context.AfterFunc(g.ctx, func() { _ = next.Close() })
			defer stop()
			up = next
			continue
		}
		if _, werr := w.Write(head.Bytes()); werr != nil && err == nil {
			err = werr
		}
		if err == nil {
			_, err = io.Copy(w, br)
		}
		return status, answered, err, refusal{}
	}
}

// dialTLS opens a new connection to host and port as connect does, with TLS that verifies host.
func (g *Gateway) dialTLS(c *held, host string, port uint16, st *state, ws core.Workspace) (net.Conn, refusal) {
	up, r := g.connect(c, host, port, st, ws)
	if up == nil {
		return nil, r
	}
	t, r := g.upstreamTLS(up, host)
	if t == nil {
		_ = up.Close()
		return nil, r
	}
	return t, refusal{}
}
