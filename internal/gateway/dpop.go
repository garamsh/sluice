package gateway

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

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

// readHeld reads h's request's body, up to maxBody and what h's workspace may still have the gateway
// hold, in the time a held body has. It returns the part it read with readBody's error, and the
// caller frees it either way. w takes the interim answer to a request that waits for one before it
// sends its body.
func (g *Gateway) readHeld(w io.Writer, h *held, req *http.Request) (*llmBody, error) {
	if err := continueBody(w, req); err != nil {
		return &llmBody{o: g.holding, workspace: h.workspace}, err
	}
	_ = h.SetReadDeadline(time.Now().Add(g.conf.LLMBodyTimeout))
	defer func() { _ = h.SetReadDeadline(time.Time{}) }()
	return g.holding.readBody(req.Body, h.workspace, maxBody)
}

// unread is the refusal of a request whose body readHeld could not read.
func (g *Gateway) unread(err error) refusal {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return refusal{http.StatusRequestTimeout, "the request's body did not come in " + g.conf.LLMBodyTimeout.String()}
	}
	return refusal{http.StatusBadRequest, "the request's body could not be read"}
}

// holdBody has the gateway hold h's request's body, so the request can be sent twice, and reports
// whether it can be: a body readHeld does not read whole is left to be read once, the part read
// first. The caller frees the body it returns, nil for a request with none.
func (g *Gateway) holdBody(w io.Writer, h *held, req *http.Request) (*llmBody, bool, refusal) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, true, refusal{}
	}
	b, err := g.readHeld(w, h, req)
	switch {
	case err == nil:
		return b, true, refusal{}
	case errors.Is(err, errBodyTooLarge), errors.Is(err, errBodiesFull):
		rest := &bodyOf{ReadCloser: req.Body, h: h}
		if len(b.b) != 0 {
			rest.first = b
			rest.from = b.reader()
		}
		req.Body = rest
		return b, false, refusal{}
	}
	b.free()
	return nil, false, g.unread(err)
}

// relayProved sends req to up with a DPoP proof that p's prover signs at the gateway's clock and
// that holds the latest nonce its origin answered, and copies the answer to w. An answer that asks
// for a nonce is not copied: the request is sent once more, over a connection redial opens, with a
// proof that holds it, when its body could be held (sluice ADR 0014). It keeps the nonce of every
// answer. body is req's when the gateway holds it already, and nil when it does not. It returns what
// relayAnswer does, or the refusal of a request it could not send.
func (g *Gateway) relayProved(w *answerWriter, h *held, req *http.Request, body *llmBody, up net.Conn, p *proofPlan, redial func() (net.Conn, refusal)) (int, bool, error, refusal) {
	replayable := true
	if body == nil {
		var r refusal
		if body, replayable, r = g.holdBody(w.w, h, req); r.status != 0 { // the gateway's own interim answer is none of the destination's
			return 0, false, nil, r
		}
	}
	if body != nil {
		defer body.free()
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
			body.putIn(send)
		}
		go h.sendOn(send, up)
		br := bufio.NewReaderSize(up, 64<<10)
		var head bytes.Buffer
		status, answered, header, err := relayHead(&head, br)
		if n := nonceOf(header); n != "" {
			g.nonces.put(p.origin, n)
		}
		if err == nil && !retried && replayable && asksForNonce(status, header) {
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
		if body != nil {
			body.freeSent()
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
	up, r := g.connect(c, host, port, netip.Addr{}, st, ws)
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
