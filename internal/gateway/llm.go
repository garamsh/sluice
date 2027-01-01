package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
)

// methodOverrides are the request headers that ask a server to take a request as another method,
// which the LLM listener never carries on: the method it counts is the one the model API gets.
var methodOverrides = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

// llmHeaders are the request headers that carry a model API's key, which the LLM listener reads
// the placeholder from and never carries on.
var llmHeaders = []string{"X-Api-Key", "Authorization"}

// serveLLM answers a request at the LLM listener (mvmd ADR 0111): /llm/<secret>/<path> from a workspace
// that binds its caller's LLM secret of that name, with the binding's placeholder in place of the
// key, goes to the secret's one host at <path> below the secret's base path (sluice ADR 0017), whatever the
// workspace's hosts, over TLS that verifies the host, with the key put in, for a path under the secret's path prefix (sluice
// ADR 0002) and models the secret allows; its answer comes back as it is, and its usage is counted. Its record, like
// every record of the gateway, holds no path, header value, prompt or answer.
func (g *Gateway) serveLLM(w http.ResponseWriter, r *http.Request) {
	now := g.conf.Now()
	rec := llmRecord{record: record{method: r.Method, port: g.conf.LLMPort}}
	c, ok := heldOf(r)
	if !ok {
		g.refuseLLM(w, rec, refusal{http.StatusInternalServerError, "the request came in on no connection of the gateway's"})
		return
	}
	if rec.source = c.source; c.tag != nil {
		rec.socket, rec.port = c.tag.path, 0
	}
	st := g.state.Load()
	if st == nil {
		g.refuseLLM(w, rec, refusal{http.StatusServiceUnavailable, "the gateway holds no table"})
		return
	}
	ws, reason, ok := st.workspaceOf(c.source, c.tag)
	if !ok {
		g.refuseLLM(w, rec, refusal{http.StatusForbidden, reason})
		return
	}
	rec.workspace = ws.ID
	name, path, ok := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/llm/"), "/")
	if !ok || !strings.HasPrefix(r.URL.EscapedPath(), "/llm/") {
		g.refuseLLM(w, rec, refusal{http.StatusNotFound, "the path is not /llm/<secret>/<path>"})
		return
	}
	b, ok := ws.LLMBinding(name)
	if !ok {
		g.refuseLLM(w, rec, refusal{http.StatusNotFound, "the workspace binds no llm secret of that name"})
		return
	}
	rec.secret = b.Secret.String()
	if !placeholderOf(r, b.Placeholder) {
		g.refuseLLM(w, rec, refusal{http.StatusUnauthorized, "the request carries no placeholder of the binding in x-api-key or Authorization"})
		return
	}
	if pause, ok := b.PausedAt(now); ok {
		g.refusePaused(w, r, rec, b.LLM.Provider, pause, now)
		return
	}
	if b.Value == "" {
		g.refuseLLM(w, rec, refusal{http.StatusServiceUnavailable, "the gateway lacks the secret's value: " + b.Lacks})
		return
	}
	to := b.Hosts[0]
	rec.host = to.Host()
	// The path as the host gets it: a prefix and a base path are judged on it.
	path = b.LLM.BasePath + "/" + path
	if !b.LLM.HoldsPath(path) {
		g.refuseLLM(w, rec, refusal{http.StatusForbidden, "the request's path is not under the secret's base path"})
		return
	}
	if !b.AllowsPath(path) {
		g.refuseLLM(w, rec, refusal{http.StatusForbidden, "the request's path is not under the secret's path prefix"})
		return
	}
	// The server lifts the deadline itself once the body has come whole.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(g.conf.LLMBodyTimeout))
	held, err := g.holding.readBody(r.Body, ws.ID, maxLLMBody)
	defer held.free()
	switch {
	case errors.Is(err, errBodyTooLarge):
		g.refuseLLM(w, rec, refusal{http.StatusRequestEntityTooLarge, "the request's body is above " + strconv.Itoa(maxLLMBody) + " bytes"})
		return
	case errors.Is(err, errBodiesFull):
		limited := rec.record
		limited.via = "llm"
		g.limited(limited, "the workspace's requests at the LLM listener hold as many bytes as they may")
		held.free()
		// The rest is read and dropped, since a client that still sends it may miss the answer.
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxLLMBody))
		http.Error(w, "the workspace has too many large requests under way", http.StatusTooManyRequests)
		return
	case errors.Is(err, os.ErrDeadlineExceeded):
		w.Header().Set("Connection", "close")
		g.refuseLLM(w, rec, refusal{http.StatusRequestTimeout, "the request's body did not come in " + g.conf.LLMBodyTimeout.String()})
		return
	case err != nil:
		g.refuseLLM(w, rec, refusal{http.StatusBadRequest, "the request's body could not be read"})
		return
	}
	mu := core.Use{Workspace: ws.ID, Secret: b.Secret}
	var no refusal
	if !g.turnsFor(len(held.b)).take(r.Context(), ws.ID, func() { rec.model, no = judge(held.b, b.LLM) }) {
		g.refuseLLM(w, rec, refusal{http.StatusServiceUnavailable, "the request ended before the gateway read its body"})
		return
	}
	if no.status != 0 {
		g.meter.Refuse(mu, rec.model, now)
		g.refuseLLM(w, rec, no)
		return
	}
	authority := net.JoinHostPort(to.Host(), strconv.Itoa(int(to.Port())))
	if to.Port() == 443 {
		authority = strings.TrimSuffix(authority, ":443")
	}
	target := "https://" + authority + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	up, err := url.Parse(target)
	if err != nil {
		g.refuseLLM(w, rec, refusal{http.StatusBadRequest, "the path is not one the gateway can send on"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, up.String(), nil)
	if err != nil {
		g.refuseLLM(w, rec, refusal{http.StatusBadRequest, "the request could not be sent on"})
		return
	}
	held.putIn(req)
	req.Header = r.Header.Clone()
	drop := slices.Concat(connectionHeaders(r.Header), llmHeaders, methodOverrides, []string{"Accept-Encoding"})
	for _, h := range drop {
		req.Header.Del(h)
	}
	// An answer the gateway can read the usage of is not compressed.
	req.Header.Set("Accept-Encoding", "identity")
	keyHeader := b.LLM.KeyHeader
	if keyHeader == "" && b.LLM.Provider == egressapi.LLMOpenAI {
		keyHeader = egressapi.KeyHeaderAuthorization
	}
	if keyHeader == egressapi.KeyHeaderAuthorization {
		req.Header.Set("Authorization", "Bearer "+string(b.Value))
	} else {
		req.Header.Set("X-Api-Key", string(b.Value))
	}
	bound := func(ws core.Workspace, _ func(reached, core.Reach, core.Addresses) bool) bool {
		now, ok := ws.LLMBinding(name)
		return ok && now.Secret == b.Secret && now.Hosts[0] == to
	}
	if !g.binds(c, ws, b) {
		g.refuseLLM(w, rec, unbound)
		return
	}
	if !c.to(to.Host(), to.Port(), nil, bound) {
		g.refuseLLM(w, rec, refusal{http.StatusForbidden, "the workspace no longer binds the secret"})
		return
	}
	defer c.nowhere()
	// The client may hold a connection to the model API from before, which dials nothing.
	if g.lostHost() {
		g.refuseLLM(w, rec, refusal{http.StatusBadGateway, hostUnknown.reason})
		return
	}
	runs := runsModel(r.Method, path)
	// A request a connection was had for may have reached the model API, answer or none.
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(context.WithValue(req.Context(), forSecret{}, b.Secret),
		&httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent.Store(true) }}))
	resp, err := g.conf.LLMClient.Do(req)
	held.freeSent()
	if err != nil {
		if d, ok := errors.AsType[*core.AddressRefusal](err); ok {
			g.ledger.Refuse(core.RefusedAddress{Workspace: ws.ID, Secret: b.Secret, Host: to.Host(), Port: to.Port()}, d.NotSet, g.conf.Now())
		}
		var attrs []any
		if runs {
			unread := sent.Load()
			g.meter.Count(mu, rec.model, now, 0, 0, unread)
			g.metrics.LLM(mu, rec.model, 0, 0, unread)
			if unread {
				attrs = []any{"usageUnread", true}
			}
		}
		g.refuseLLM(w, rec, refusal{http.StatusBadGateway, "the model API did not answer: " + reasonOf(err)}, attrs...)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for _, h := range connectionHeaders(resp.Header) {
		resp.Header.Del(h)
	}
	maps.Copy(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	// Only the answer of a request that runs a model is kept to read a usage from.
	var scan *usageScan
	if runs {
		scan = &usageScan{stream: strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")}
	}
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if scan != nil {
				_, _ = scan.Write(buf[:n])
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			break
		}
	}
	var in, out int64
	unread := false
	if runs {
		scan.end()
		in, out, unread = scan.in, scan.out, usageDue(path, resp.StatusCode) && scan.unread()
		g.meter.Count(mu, rec.model, now, in, out, unread)
		g.metrics.LLM(mu, rec.model, in, out, unread)
	}
	g.conf.Log.Info("egress llm", append(rec.attrs(), "outcome", "forwarded", "status", resp.StatusCode,
		"inputTokens", in, "outputTokens", out, "usageUnread", unread)...)
}

// llmRecord is the record of a request at the LLM listener: a record, and the secret's name and
// the model the request names.
type llmRecord struct {
	record
	secret string
	model  string
}

func (r llmRecord) attrs() []any {
	return append(r.record.attrs(), "listener", "llm", "secret", r.secret, "model", r.model)
}

// refuseLLM logs and answers the refusal r, with attrs added to its line.
func (g *Gateway) refuseLLM(w http.ResponseWriter, rec llmRecord, r refusal, attrs ...any) {
	g.conf.Log.Warn("egress refused", append(append(rec.attrs(), "outcome", "refused", "status", r.status, "reason", r.reason), attrs...)...)
	http.Error(w, r.reason, r.status)
}

// refusePaused answers a request for a paused key 429, with the reason in the error body of the
// model API's provider, Retry-After when the pause ends, and x-should-retry: false, which keeps the
// providers' SDKs from sending it again at once. The answer goes before the request's body is read;
// what the client still sends is then dropped, since one cut off while it sends may miss the answer.
func (g *Gateway) refusePaused(w http.ResponseWriter, r *http.Request, rec llmRecord, provider string, p core.Pause, now time.Time) {
	reason := "the key is paused: " + p.Reason
	g.conf.Log.Warn("egress refused", append(rec.attrs(), "outcome", "refused", "status", http.StatusTooManyRequests, "reason", reason)...)
	detail := map[string]any{"type": "rate_limit_error", "message": reason}
	answer := map[string]any{"type": "error", "error": detail}
	if provider == egressapi.LLMOpenAI {
		detail["param"], detail["code"] = nil, nil
		answer = map[string]any{"error": detail}
	}
	b, err := json.Marshal(answer)
	if err != nil {
		panic(err) // Strings and nils alone always marshal.
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	h.Set("X-Should-Retry", "false")
	if !p.Until.IsZero() {
		// Whole seconds, rounded up, so that a client that waits them finds the pause over,
		// and at most a day: a far end is past what a time.Duration holds.
		wait := min(p.Until.Sub(now), 24*time.Hour)
		h.Set("Retry-After", strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10))
	}
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write(b)
	_ = rc.Flush()
	_ = rc.SetReadDeadline(time.Now().Add(g.conf.LLMBodyTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxLLMBody))
}

// placeholderOf reports whether r carries placeholder in place of a model API's key: x-api-key, or
// Authorization as a bearer token, compared in constant time.
func placeholderOf(r *http.Request, placeholder string) bool {
	for _, v := range []string{r.Header.Get("X-Api-Key"), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")} {
		if v != "" && subtle.ConstantTimeCompare([]byte(v), []byte(placeholder)) == 1 {
			return true
		}
	}
	return false
}

// The bodies refused because an upstream could run another model than the one the gateway checks, or
// because the gateway does not read them to their end.
var (
	// errNotUTF8 is a body that is not in UTF-8, as JSON must be (RFC 8259 section 8.1), which two
	// readers could take for different text.
	errNotUTF8 = errors.New("the body is not UTF-8")
	// errPreset is a body that names a preset, which the upstream stores and which can set the model.
	errPreset = errors.New("the body names a preset, whose model the gateway cannot check")
	// errFallbacks is a body whose fallback models are in a form the gateway cannot read.
	errFallbacks = errors.New("the body's models or fallbacks is not a list of model names or of objects that name a model")
	// errTooMany is a body with a list longer than the gateway reads.
	errTooMany = errors.New("the body lists more models, fallbacks or tools than the gateway takes")
)

// maxFallbacks bounds each list of a body's fallback models.
const maxFallbacks = 100

// modelFields are the top-level fields modelsOf reads.
var modelFields = []string{"model", "models", "fallbacks", "preset"}

// judge returns the model body names, as modelsOf does, and why a secret with the settings l refuses
// body, a refusal with no status for one it allows.
func judge(body []byte, l *core.LLM) (string, refusal) {
	if !utf8.Valid(body) {
		return "", refusal{http.StatusBadRequest, errNotUTF8.Error()}
	}
	exact := modelFields
	if l.DeniesRemoteTools {
		exact = slices.Concat(modelFields, toolFields)
	}
	var o map[string][]byte
	if json.Valid(body) {
		var err error
		if o, err = fieldsOf(body, exact...); err != nil {
			return "", refusal{http.StatusBadRequest, err.Error()}
		}
	}
	model, fallbacks, err := modelsOf(o, l.Allows)
	switch {
	case err != nil:
		return "", refusal{http.StatusBadRequest, err.Error()}
	case !l.Allows(model):
		return model, refusal{http.StatusForbidden, "the request names no model the secret allows"}
	case !fallbacks:
		return model, refusal{http.StatusForbidden, "the request names a fallback model the secret does not allow"}
	case !l.DeniesRemoteTools:
		return model, refusal{}
	}
	field, err := remoteToolIn(o)
	if err != nil {
		return model, refusal{http.StatusBadRequest, err.Error()}
	}
	if field != "" {
		return model, refusal{http.StatusForbidden, "the request's " + field + " asks the model API to run, fetch or store something itself, which the secret denies"}
	}
	return model, refusal{}
}

// modelsOf returns the model that o, the top-level fields of a request's JSON body, names at
// "model", and whether allows holds for every fallback model it names at "models" and "fallbacks",
// none for null. It reads neither list past the first model that is not allowed. The model is "" for
// a body that names none, or names what is not a model's name, so that no record holds what a
// workspace put there. A body the upstream could run another model from is errAmbiguous, errPreset
// or errFallbacks, and one with a list above maxFallbacks errTooMany.
func modelsOf(o map[string][]byte, allows func(string) bool) (model string, fallbacks bool, err error) {
	if _, ok := o["preset"]; ok {
		return "", false, errPreset
	}
	if name, _ := textOf(o["model"]); egressapi.IsModel(string(name)) {
		model = string(name)
	}
	for _, key := range []string{"models", "fallbacks"} {
		v, ok := o[key]
		if !ok || string(v) == "null" {
			continue
		}
		c := &cursor{b: v}
		if c.next() != '[' {
			return "", false, errFallbacks
		}
		for n := 0; c.more(']'); n++ {
			if n == maxFallbacks {
				return "", false, errTooMany
			}
			e := c.value()
			if e[0] == '{' {
				entry, err := fieldsOf(e, "model")
				if err != nil {
					return "", false, err
				}
				e = entry["model"]
			}
			name, ok := textOf(e)
			if !ok {
				return "", false, errFallbacks
			}
			if !allows(string(name)) {
				return model, false, nil
			}
		}
	}
	return model, true, nil
}

// connectionHeaders returns the hop-by-hop headers of h, with those its Connection header names.
func connectionHeaders(h http.Header) []string {
	out := append([]string(nil), hopByHop...)
	for _, v := range h.Values("Connection") {
		for f := range strings.SplitSeq(v, ",") {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
	}
	return out
}

// reasonOf is the reason of a failed request to a model API: a dial's refusal as the address check
// gave it, else that it failed, without the error's text, which may name the URL and so its path.
func reasonOf(err error) string {
	if d, ok := errors.AsType[*core.AddressRefusal](err); ok {
		return d.Reason
	}
	return "the request failed"
}

// logUsage logs the counts of each minute that ended, at each tick, until the gateway is closed.
func (g *Gateway) logUsage(tick <-chan time.Time) {
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-tick:
		}
		now := g.conf.Now()
		usage := g.meter.Take(now)
		g.ledger.Close(now, usage)
		for _, u := range usage {
			g.conf.Log.Info("egress llm usage", "workspace", u.Workspace, "secret", u.Secret.String(), "model", u.Model,
				"minute", u.Minute.UTC(), "requests", u.Requests, "inputTokens", u.InputTokens, "outputTokens", u.OutputTokens, "refused", u.Refused, "unreadRequests", u.UnreadRequests)
		}
	}
}
