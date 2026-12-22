package gateway

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
)

// maxLLMBody bounds a request the LLM listener reads to find its model; a larger one is refused
// 413.
const maxLLMBody = 32 << 20

// llmHeaders are the request headers that carry a model API's key, which the LLM listener reads
// the placeholder from and never carries on.
var llmHeaders = []string{"X-Api-Key", "Authorization"}

// serveLLM answers a request at the LLM listener (mvmd ADR 0111): /llm/<secret>/<path> from a workspace
// that binds its caller's LLM secret of that name, with the binding's placeholder in place of the
// key, goes to the secret's one host at <path> below the secret's base path (sluice ADR 0017), over
// TLS that verifies the host, with the key put in, for a path under the secret's path prefix (sluice
// ADR 0002) and models the secret allows, within its limits; its answer comes back as it is, and its usage is counted. Its record, like
// every record of the gateway, holds no path, header value, prompt or answer.
func (g *Gateway) serveLLM(w http.ResponseWriter, r *http.Request) {
	now := g.conf.Now()
	rec := llmRecord{record: record{method: r.Method, port: g.conf.LLMPort}}
	tag, onSocket := socketOfRequest(r)
	if onSocket {
		rec.socket, rec.port = tag.path, 0
	} else if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		rec.source = ap.Addr().Unmap()
	}
	st := g.state.Load()
	if st == nil {
		g.refuseLLM(w, rec, refusal{http.StatusServiceUnavailable, "the gateway holds no table"})
		return
	}
	var at *socketTag
	if onSocket {
		at = &tag
	}
	ws, reason, ok := st.workspaceOf(rec.source, at)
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
	if b.Value == "" {
		g.refuseLLM(w, rec, refusal{http.StatusServiceUnavailable, "the gateway lacks the secret's value: " + b.Lacks})
		return
	}
	to := b.Hosts[0]
	rec.host = to.Name()
	if !ws.Permits(to.Name(), to.Port()) {
		g.refuseLLM(w, rec, refusal{http.StatusForbidden, "the secret's host is not one of the workspace's hosts"})
		return
	}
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
	body, err := io.ReadAll(io.LimitReader(r.Body, maxLLMBody+1))
	if err != nil {
		g.refuseLLM(w, rec, refusal{http.StatusBadRequest, "the request's body could not be read"})
		return
	}
	if len(body) > maxLLMBody {
		g.refuseLLM(w, rec, refusal{http.StatusRequestEntityTooLarge, "the request's body is above " + strconv.Itoa(maxLLMBody) + " bytes"})
		return
	}
	mu := core.Use{Workspace: ws.ID, Secret: b.Secret}
	var fallbacks []string
	rec.model, fallbacks, err = modelsOf(body)
	if err != nil {
		g.meter.Refuse(mu, "", now)
		g.refuseLLM(w, rec, refusal{http.StatusBadRequest, err.Error()})
		return
	}
	if !b.LLM.Allows(rec.model) {
		g.meter.Refuse(mu, rec.model, now)
		g.refuseLLM(w, rec, refusal{http.StatusForbidden, "the request names no model the secret allows"})
		return
	}
	if slices.ContainsFunc(fallbacks, func(m string) bool { return !b.LLM.Allows(m) }) {
		g.meter.Refuse(mu, rec.model, now)
		g.refuseLLM(w, rec, refusal{http.StatusForbidden, "the request names a fallback model the secret does not allow"})
		return
	}
	if b.LLM.DeniesRemoteTools {
		field, err := remoteToolIn(body)
		if err != nil {
			g.meter.Refuse(mu, rec.model, now)
			g.refuseLLM(w, rec, refusal{http.StatusBadRequest, err.Error()})
			return
		}
		if field != "" {
			g.meter.Refuse(mu, rec.model, now)
			g.refuseLLM(w, rec, refusal{http.StatusForbidden, "the request's " + field + " asks the model API to run, fetch or store something itself, which the secret denies"})
			return
		}
	}
	if l, until := g.meter.Admit(mu, rec.model, b.LLM.Limits, now); l != "" {
		limit := limitOf(l)
		g.conf.Log.Warn("egress llm limit", "workspace", ws.ID, "secret", rec.secret, "model", rec.model,
			"limit", limit, "at", now.UTC(), "retryAfter", until.UTC())
		g.metrics.Limit(mu, rec.model, l)
		g.ledger.Add(core.Record{LLMLimit: &core.LimitHit{Workspace: ws.ID, Secret: b.Secret, Model: rec.model, Limit: l, At: now.UTC(), RetryAfter: until.UTC()}})
		w.Header().Set("Retry-After", strconv.FormatInt(int64(until.Sub(now).Round(time.Second)/time.Second), 10))
		g.refuseLLM(w, rec, refusal{http.StatusTooManyRequests, "the request is past the secret's " + limit + " limit"})
		return
	}

	authority := to.Name()
	if to.Port() != 443 {
		authority += ":" + strconv.Itoa(int(to.Port()))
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
	req, err := http.NewRequestWithContext(r.Context(), r.Method, up.String(), bytes.NewReader(body))
	if err != nil {
		g.refuseLLM(w, rec, refusal{http.StatusBadRequest, "the request could not be sent on"})
		return
	}
	req.Header = r.Header.Clone()
	for _, h := range append(append(connectionHeaders(r.Header), llmHeaders...), "Accept-Encoding") {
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
	resp, err := g.conf.LLMClient.Do(req)
	if err != nil {
		g.meter.Count(mu, rec.model, now, 0, 0)
		g.metrics.LLM(mu, rec.model, 0, 0)
		g.refuseLLM(w, rec, refusal{http.StatusBadGateway, "the model API did not answer: " + reasonOf(err)})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for _, h := range connectionHeaders(resp.Header) {
		resp.Header.Del(h)
	}
	maps.Copy(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	scan := &usageScan{stream: strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")}
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			_, _ = scan.Write(buf[:n])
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
	scan.end()
	g.meter.Count(mu, rec.model, now, scan.in, scan.out)
	g.metrics.LLM(mu, rec.model, scan.in, scan.out)
	g.conf.Log.Info("egress llm", append(rec.attrs(), "outcome", "forwarded", "status", resp.StatusCode,
		"inputTokens", scan.in, "outputTokens", scan.out)...)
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

func (g *Gateway) refuseLLM(w http.ResponseWriter, rec llmRecord, r refusal) {
	g.conf.Log.Warn("egress refused", append(rec.attrs(), "outcome", "refused", "status", r.status, "reason", r.reason)...)
	http.Error(w, r.reason, r.status)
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

// The bodies refused because an upstream could run another model than the one the gateway checks.
var (
	// errAmbiguous is a body, or an object in it the gateway reads, that holds a key twice, or a key
	// that is one of those the gateway reads under case folding alone. encoding/json matches a
	// field's name without case and takes the last match, while a model API reads the exact key, so
	// such a body would pass the check with one model and run another.
	errAmbiguous = errors.New("the body holds a key the gateway reads more than once or under another case")
	// errPreset is a body that names a preset, which the upstream stores and which can set the model.
	errPreset = errors.New("the body names a preset, whose model the gateway cannot check")
	// errFallbacks is a body whose fallback models are in a form the gateway cannot read.
	errFallbacks = errors.New("the body's models or fallbacks is not a list of model names or of objects that name a model")
)

// modelsOf returns the model a request's JSON body names at its exact top-level key "model", and
// the fallback models it names at "models" and "fallbacks", none for null, as they are written. The model is ""
// for a body that is not one JSON object, names none, or names what is not a model's name, so that
// no record holds what a workspace put there. A body the upstream could run another model from is
// errAmbiguous, errPreset or errFallbacks.
func modelsOf(body []byte) (model string, fallbacks []string, err error) {
	o, err := objectOf(body, "model", "models", "fallbacks", "preset")
	if err != nil || o == nil {
		return "", nil, err
	}
	if _, ok := o["preset"]; ok {
		return "", nil, errPreset
	}
	for _, key := range []string{"models", "fallbacks"} {
		v, ok := o[key]
		if !ok {
			continue
		}
		var entries []json.RawMessage
		if json.Unmarshal(v, &entries) != nil {
			return "", nil, errFallbacks
		}
		for _, e := range entries {
			if e[0] == '{' {
				entry, err := objectOf(e, "model")
				if err != nil {
					return "", nil, err
				}
				e = entry["model"]
			}
			name, ok := stringOf(e)
			if !ok {
				return "", nil, errFallbacks
			}
			fallbacks = append(fallbacks, name)
		}
	}
	model, _ = stringOf(o["model"])
	if !egressapi.IsModel(model) {
		return "", fallbacks, nil
	}
	return model, fallbacks, nil
}

// stringOf returns the JSON string v is, and false for any other value, null and none included.
func stringOf(v json.RawMessage) (string, bool) {
	var s *string
	if json.Unmarshal(v, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

// objectOf returns the members of the one JSON object b is, or nil when it is not one. An object
// that holds a key twice, or a key that is one of exact under case folding and not as it is
// written, is errAmbiguous.
func objectOf(b []byte, exact ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, nil
	}
	o := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, nil
		}
		key, _ := t.(string)
		_, twice := o[key]
		if twice || foldsTo(key, exact) {
			return nil, errAmbiguous
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, nil
		}
		o[key] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil
	}
	return o, nil
}

// foldsTo reports whether key is one of exact under case folding and not as it is written.
func foldsTo(key string, exact []string) bool {
	return slices.ContainsFunc(exact, func(k string) bool { return key != k && strings.EqualFold(key, k) })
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
				"minute", u.Minute.UTC(), "requests", u.Requests, "inputTokens", u.InputTokens, "outputTokens", u.OutputTokens, "refused", u.Refused)
		}
	}
}
