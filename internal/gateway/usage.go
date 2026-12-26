package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// maxUsageScan bounds what the gateway keeps of an answer to read its usage from: the whole of an
// answer that is not a stream, and one line of a stream. An answer or a line past it is carried
// whole, and the usage it held is not read.
const maxUsageScan = 4 << 20

// usageScan reads the tokens an answer's usage counts, as the answer is carried: the input
// tokens, its cache's among them, and the output tokens. Anthropic's Messages API counts them in
// usage, or in a stream's message_start in message.usage and its message_delta in usage, the
// output there counted so far, and leaves the cache's tokens out of input_tokens. OpenAI's
// Responses API counts them in usage, or in the response.usage of the event a stream ends with, and
// its Chat Completions API in usage, a stream's last chunk where the request asked for it; both
// count cached tokens within the input, so the details that name them are not added. Each count is
// the largest any part of the answer gives.
type usageScan struct {
	stream bool
	buf    []byte
	over   bool
	in     int64
	out    int64
	total  int64

	hasIn, hasOut, hasTotal bool
	// final is set by a usage other than a message_start's, which counts the answer so far.
	final bool
	// ended is set by the event a stream ends with.
	ended bool
}

// Write takes the next bytes of the answer.
func (s *usageScan) Write(p []byte) (int, error) {
	n := len(p)
	if !s.stream {
		s.keep(p)
		return n, nil
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			s.keep(p)
			break
		}
		s.keep(p[:i])
		if !s.over {
			s.line(s.buf)
		}
		s.buf, s.over = s.buf[:0], false
		p = p[i+1:]
	}
	return n, nil
}

func (s *usageScan) keep(p []byte) {
	if s.over || len(s.buf)+len(p) > maxUsageScan {
		s.over = true
		return
	}
	s.buf = append(s.buf, p...)
}

// line reads one line of a stream: a data line's JSON, or the [DONE] a Chat Completions stream ends
// with.
func (s *usageScan) line(l []byte) {
	data, ok := bytes.CutPrefix(bytes.TrimSuffix(l, []byte("\r")), []byte("data:"))
	if !ok {
		return
	}
	if data = bytes.TrimSpace(data); string(data) == "[DONE]" {
		s.ended = true
		return
	}
	s.read(data)
}

// end reads what is left once the answer has been carried: an answer that is not a stream, or a
// stream's last line when no newline follows it.
func (s *usageScan) end() {
	switch {
	case s.over:
	case s.stream:
		s.line(s.buf)
	default:
		s.read(s.buf)
	}
}

// unread reports whether the answer's usage was not read whole: none, one without the output of an
// input that is not the whole total, or a stream's that did not come to its end.
func (s *usageScan) unread() bool {
	output := s.hasOut || s.hasTotal && s.total == s.in
	return !s.final || !s.hasIn || !output || s.stream && !s.ended
}

type usageFields struct {
	InputTokens         *int64 `json:"input_tokens"`
	CacheCreationTokens int64  `json:"cache_creation_input_tokens"`
	CacheReadTokens     int64  `json:"cache_read_input_tokens"`
	OutputTokens        *int64 `json:"output_tokens"`
	PromptTokens        *int64 `json:"prompt_tokens"`
	CompletionTokens    *int64 `json:"completion_tokens"`
	TotalTokens         *int64 `json:"total_tokens"`
}

// usageHolder is a JSON object that may hold a usage.
type usageHolder struct {
	Usage *usageFields `json:"usage"`
}

func (s *usageScan) read(js []byte) {
	// The members beside usage are kept raw: one API's message or response is another's text.
	var v struct {
		usageHolder
		Type     json.RawMessage `json:"type"`
		Message  json.RawMessage `json:"message"`
		Response json.RawMessage `json:"response"`
	}
	if json.Unmarshal(js, &v) != nil {
		return
	}
	switch string(v.Type) {
	case `"message_stop"`, `"response.completed"`, `"response.incomplete"`, `"response.failed"`:
		s.ended = true
	}
	s.count(v.Usage, true)
	s.count(usageOf(v.Message), false)
	s.count(usageOf(v.Response), true)
}

// usageOf returns the usage of the object js, or nil when it holds none.
func usageOf(js json.RawMessage) *usageFields {
	var h usageHolder
	if json.Unmarshal(js, &h) != nil {
		return nil
	}
	return h.Usage
}

// count takes the counts u gives, a final one when it counts the whole answer.
func (s *usageScan) count(u *usageFields, final bool) {
	if u == nil || u.InputTokens == nil && u.OutputTokens == nil && u.PromptTokens == nil && u.CompletionTokens == nil {
		return
	}
	s.final = s.final || final
	// The cache's members are beside input_tokens in Anthropic's shape alone: prompt_tokens holds
	// the cache's tokens. An answer that names a count under both names gives it once.
	if u.InputTokens != nil || u.PromptTokens != nil {
		in := deref(u.InputTokens)
		if deref(u.PromptTokens) <= 0 {
			in += u.CacheCreationTokens + u.CacheReadTokens
		}
		s.hasIn, s.in = true, max(s.in, in, deref(u.PromptTokens))
	}
	if u.OutputTokens != nil || u.CompletionTokens != nil {
		s.hasOut, s.out = true, max(s.out, deref(u.OutputTokens), deref(u.CompletionTokens))
	}
	if u.TotalTokens != nil {
		s.hasTotal, s.total = true, max(s.total, *u.TotalTokens)
	}
}

func deref(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}

// notRun are the ends of the paths that run no model whatever the method: a count of a request's
// tokens and a cancellation.
var notRun = []string{"/count_tokens", "/input_tokens", "/cancel"}

// storedCompletion matches the path of one stored chat completion, which a POST only updates.
var storedCompletion = regexp.MustCompile(`/chat/completions/chatcmpl-[A-Za-z0-9_-]+$`)

// runsModel reports whether a request of method to path runs a model, the only kind of request the
// gateway counts. A GET, HEAD, OPTIONS or DELETE runs none, and a usage its answer holds is the one
// of the request that made it; nor does one to a path of notRun or of a stored chat completion.
// Any other method or path runs one, so that its tokens are never taken for none.
func runsModel(method, path string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodDelete:
		return false
	}
	path = strings.TrimRight(path, "/")
	return !storedCompletion.MatchString(path) &&
		!slices.ContainsFunc(notRun, func(end string) bool { return strings.HasSuffix(path, end) })
}

// usageDue reports whether the usage of an answer of status to a request to path that runs a model is
// read: one that succeeded, but a moderation's, which counts no tokens.
func usageDue(path string, status int) bool {
	return status >= 200 && status <= 299 && !strings.HasSuffix(strings.TrimRight(path, "/"), "/moderations")
}
