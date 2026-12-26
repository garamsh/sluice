package gateway_test

import (
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// streamAnswer answers with each event as server-sent events.
func streamAnswer(events ...string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, e := range events {
			_, _ = io.WriteString(w, e+"\n\n")
			w.(http.Flusher).Flush()
		}
	}
}

// The Responses API's usage and the events a stream of it ends with, as OpenAI's reference and its
// SDK's types give them: cached tokens are among input_tokens.
const (
	responsesUsage = `"usage":{"input_tokens":36,"input_tokens_details":{"cached_tokens":30},` +
		`"output_tokens":87,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":123}`
	responseCreated = "event: response.created\n" +
		`data: {"type":"response.created","sequence_number":0,"response":{"id":"resp_1","object":"response","status":"in_progress","usage":null}}`
)

// responseEnd is the event of kind a Responses stream ends with, its response holding member.
func responseEnd(kind, status, member string) string {
	return "event: " + kind + "\n" + `data: {"type":"` + kind + `","sequence_number":9,"response":{"id":"resp_1",` +
		`"object":"response","status":"` + status + `",` + member + `}}`
}

func TestLLM_ReadsAnAnswersUsageOrCountsItAsUnread(t *testing.T) {
	long := strings.Repeat("a", 4<<20)
	chunk := `data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"a"}}],"usage":null}`
	lastChunk := `data: {"object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":19,` +
		`"completion_tokens":10,"total_tokens":29,"prompt_tokens_details":{"cached_tokens":16}}}`
	tests := []struct {
		name    string
		path    string
		status  int
		answer  func(w http.ResponseWriter)
		in, out int
		unread  bool
	}{
		{name: "a response", path: "/v1/responses",
			answer: jsonAnswer(`{"id":"resp_1","object":"response","status":"completed",` + responsesUsage + `}`), in: 36, out: 87},
		{name: "a response's completed stream", path: "/v1/responses",
			answer: streamAnswer(responseCreated, responseEnd("response.completed", "completed", responsesUsage)), in: 36, out: 87},
		{name: "a response's incomplete stream", path: "/v1/responses",
			answer: streamAnswer(responseCreated, responseEnd("response.incomplete", "incomplete", responsesUsage)), in: 36, out: 87},
		{name: "a response's failed stream", path: "/v1/responses",
			answer: streamAnswer(responseCreated, responseEnd("response.failed", "failed", responsesUsage)), in: 36, out: 87},
		{name: "a failed stream with no usage", path: "/v1/responses",
			answer: streamAnswer(responseCreated, responseEnd("response.failed", "failed", `"usage":null`)), unread: true},
		{name: "a stream cut before its end", path: "/v1/responses",
			answer: streamAnswer(responseCreated), unread: true},
		{name: "a stream's end above the bound", path: "/v1/responses",
			answer: streamAnswer(responseEnd("response.completed", "completed", `"output":"`+long+`",`+responsesUsage)), unread: true},
		{name: "a queued response", path: "/v1/responses",
			answer: jsonAnswer(`{"id":"resp_1","object":"response","status":"queued","usage":null}`), unread: true},
		{name: "an answer above the bound", path: "/v1/responses",
			answer: jsonAnswer(`{"output":"` + long + `",` + responsesUsage + `}`), unread: true},
		{name: "a shape the gateway does not know", path: "/v1/responses",
			answer: jsonAnswer(`{"usage":{"tokens":9}}`), unread: true},
		{name: "an input with no output", path: "/v1/responses",
			answer: jsonAnswer(`{"usage":{"input_tokens":36,"total_tokens":123}}`), in: 36, unread: true},
		{name: "a message of text beside its usage", path: "/v1/messages",
			answer: jsonAnswer(`{"message":"ok","response":"ok","usage":{"input_tokens":3,"output_tokens":4}}`), in: 3, out: 4},
		{name: "an embedding, which has no output", path: "/v1/embeddings",
			answer: jsonAnswer(`{"usage":{"prompt_tokens":8,"total_tokens":8}}`), in: 8},
		{name: "a chat stream with its usage", path: "/v1/chat/completions",
			answer: streamAnswer(chunk, lastChunk, "data: [DONE]"), in: 19, out: 10},
		{name: "a chat stream with no usage asked for", path: "/v1/chat/completions",
			answer: streamAnswer(chunk, "data: [DONE]"), unread: true},
		{name: "a message stream cut after its start", path: "/v1/messages",
			answer: streamAnswer(`data: {"type":"message_start","message":{"usage":{"input_tokens":20,"output_tokens":1}}}`),
			in:     20, out: 1, unread: true},
		{name: "a stream's last line with no newline", path: "/v1/responses",
			answer: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, `data: {"type":"response.completed","response":{`+responsesUsage+`}}`)
			}, in: 36, out: 87},
		{name: "counts under both names", path: "/v1/chat/completions",
			answer: jsonAnswer(`{"usage":{"prompt_tokens":19,"input_tokens":19,"completion_tokens":10,"output_tokens":10,"total_tokens":29}}`),
			in:     19, out: 10},
		{name: "a cache's member beside prompt_tokens", path: "/v1/chat/completions",
			answer: jsonAnswer(`{"usage":{"prompt_tokens":19,"cache_read_input_tokens":16,"completion_tokens":10,"total_tokens":29}}`),
			in:     19, out: 10},
		{name: "a cache's member beside both input names", path: "/v1/chat/completions",
			answer: jsonAnswer(`{"usage":{"prompt_tokens":19,"input_tokens":19,"cache_read_input_tokens":16,"completion_tokens":10,"total_tokens":29}}`),
			in:     19, out: 10},
		{name: "a prompt_tokens of 0 beside the cache", path: "/v1/messages",
			answer: jsonAnswer(`{"usage":{"prompt_tokens":0,"input_tokens":3,"cache_read_input_tokens":110,"output_tokens":4}}`),
			in:     113, out: 4},
		{name: "a count of tokens", path: "/v1/messages/count_tokens",
			answer: jsonAnswer(`{"input_tokens":14}`)},
		{name: "a count of a response's tokens", path: "/v1/responses/input_tokens",
			answer: jsonAnswer(`{"object":"response.input_tokens","input_tokens":11}`)},
		{name: "an error", path: "/v1/responses", status: http.StatusBadRequest,
			answer: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":{"message":"no","type":"invalid_request_error"}}`)
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			u := &upstream{answer: tt.answer}
			f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
			require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMOpenAI)))

			resp := f.llmSendTo(loopback, "claude", tt.path, "Authorization", "Bearer "+llmPlaceholder, http.MethodPost, `{"model":"m-a"}`)
			_, err := io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)
			status := tt.status
			if status == 0 {
				status = http.StatusOK
			}
			require.Equal(t, status, resp.StatusCode)

			l := f.waitLine("egress llm")
			assert.EqualValues(t, tt.in, l["inputTokens"])
			assert.EqualValues(t, tt.out, l["outputTokens"])
			assert.Equal(t, tt.unread, l["usageUnread"])
		})
	}
}

func TestLLM_HoldsTheRequestsWhoseUsageWasUnreadInTheMinutesRecord(t *testing.T) {
	f := newFixture(t)
	u := &upstream{answer: jsonAnswer(`{}`)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	f.setNow(time.Date(2026, 12, 13, 10, 0, 30, 0, time.UTC))
	require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMAnthropic)))

	resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
	require.Equal(t, http.StatusOK, resp.StatusCode, body(t, resp))
	f.waitLine("egress llm")
	f.setNow(time.Date(2026, 12, 13, 10, 1, 30, 0, time.UTC))
	l := f.usageLine("m-a")
	assert.EqualValues(t, 1, l["requests"])
	assert.EqualValues(t, 1, l["unreadRequests"])
	recs := readRecords(t, f.gw, "", 0).Records
	require.Len(t, recs, 1)
	require.NotNil(t, recs[0].LLMUsage)
	assert.EqualValues(t, 1, recs[0].LLMUsage.UnreadRequests)
}

// A retrieval, a list, a cancellation and a deletion run no model: the response one of them answers
// holds the usage of the request that made it, which is counted there or, made in the background, is
// left unread.
func TestLLM_CountsTheRequestsThatRunAModelAlone(t *testing.T) {
	f := newFixture(t)
	answer := `{"id":"resp_1","object":"response","status":"completed",` + responsesUsage + `}`
	u := &upstream{answer: jsonAnswer(answer)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	f.setNow(time.Date(2026, 12, 13, 10, 0, 30, 0, time.UTC))
	require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMOpenAI)))

	send := func(method, path string) {
		resp := f.llmSendTo(loopback, "claude", path, "Authorization", "Bearer "+llmPlaceholder, method, `{"model":"m-a"}`)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s %s: %s", method, path, body(t, resp))
	}
	send(http.MethodGet, "/v1/responses/resp_1")
	send(http.MethodGet, "/v1/responses")
	send(http.MethodPost, "/v1/responses/resp_1/cancel")
	send(http.MethodDelete, "/v1/responses/resp_1")
	send(http.MethodPost, "/v1/responses/input_tokens")
	send(http.MethodPost, "/v1/chat/completions/chatcmpl-A1_b-2")
	send(http.MethodOptions, "/v1/responses")
	send(http.MethodPost, "/v1/responses")
	require.Eventually(t, func() bool { return len(f.linesOf("egress llm")) == 8 }, 5*time.Second, 10*time.Millisecond)

	f.setNow(time.Date(2026, 12, 13, 10, 1, 30, 0, time.UTC))
	l := f.usageLine("m-a")
	assert.EqualValues(t, 1, l["requests"])
	assert.EqualValues(t, 36, l["inputTokens"])
	assert.EqualValues(t, 87, l["outputTokens"])
	assert.EqualValues(t, 0, l["unreadRequests"])
}

// A method the gateway does not know, and a path under chat completions that names no stored one,
// run a model.
func TestLLM_CountsAMethodOrPathItDoesNotKnow(t *testing.T) {
	for _, r := range [][2]string{{"post", "/v1/responses"}, {http.MethodPut, "/v1/responses"}, {http.MethodPatch, "/v1/responses"},
		{"QUERY", "/v1/responses"}, {http.MethodPost, "/v1/chat/completions/batch"},
		{http.MethodPost, "/v1/chat/completions/chatcmpl-1/again"}} {
		f := newFixture(t)
		u := &upstream{answer: jsonAnswer(`{` + responsesUsage + `}`)}
		f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
		require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMOpenAI)))
		resp := f.llmSendTo(loopback, "claude", r[1], "Authorization", "Bearer "+llmPlaceholder, r[0], `{"model":"m-a"}`)
		_, err := io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		assert.EqualValues(t, 36, f.waitLine("egress llm")["inputTokens"], "%s %s", r[0], r[1])
	}
}

func TestLLM_CarriesNoHeaderThatNamesAnotherMethod(t *testing.T) {
	f := newFixture(t)
	u := &upstream{answer: jsonAnswer(`{}`)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMOpenAI)))
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		req, err := http.NewRequest(http.MethodGet, "http://"+f.llmListeners[0].Addr().String()+"/llm/claude/v1/responses",
			strings.NewReader(`{"model":"m-a"}`))
		require.NoError(t, err)
		req.Header.Set("X-Api-Key", llmPlaceholder)
		req.Header.Set(h, http.MethodPost)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		sent := u.sent()
		assert.Empty(t, sent[len(sent)-1].Header.Get(h), h)
	}
}

// A request the model API got and was left before it answered is unread; one that reached no model
// API is not.
func TestLLM_CountsARequestSentAndNotAnsweredAsUnread(t *testing.T) {
	for name, tt := range map[string]struct {
		sent   bool
		unread int
	}{"sent": {true, 1}, "no connection": {false, 0}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			got, release := make(chan struct{}), make(chan struct{})
			if tt.sent {
				f.serveUpstream(newIssuer(t), "api.anthropic.com", &upstream{answer: func(http.ResponseWriter) {
					close(got)
					<-release
				}})
			}
			t.Cleanup(func() { close(release) })
			f.setNow(time.Date(2026, 12, 13, 10, 0, 30, 0, time.UTC))
			require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMOpenAI)))

			c := dialFrom(t, loopback, f.llmListeners[0].Addr().String())
			const b = `{"model":"m-a"}`
			_, err := fmt.Fprintf(c, "POST /llm/claude/v1/responses HTTP/1.1\r\nHost: x\r\nX-Api-Key: %s\r\nContent-Length: %d\r\n\r\n%s",
				llmPlaceholder, len(b), b)
			require.NoError(t, err)
			if tt.sent {
				<-got
				require.NoError(t, c.Close())
			}
			line := f.waitLine("egress refused")
			assert.Equal(t, tt.sent, line["usageUnread"] == true, "usageUnread in %v", line)

			f.setNow(time.Date(2026, 12, 13, 10, 1, 30, 0, time.UTC))
			l := f.usageLine("m-a")
			assert.EqualValues(t, 1, l["requests"])
			assert.EqualValues(t, tt.unread, l["unreadRequests"])
		})
	}
}

// The answer of a request that is not counted is carried on and not kept: kept, the unfinished
// answers below would hold 64 MiB or more.
func TestLLM_KeepsNoAnswerItDoesNotReadAUsageFrom(t *testing.T) {
	const n = 16
	f := newFixture(t)
	hold := make(chan struct{})
	big := strings.Repeat("a", 4<<20-100)
	f.serveUpstream(newIssuer(t), "api.anthropic.com", &upstream{answer: func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, big)
		w.(http.Flusher).Flush()
		<-hold
	}})
	t.Cleanup(func() { close(hold) })
	require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMOpenAI)))
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}

	before := heap()
	for range n {
		resp := f.llmSendTo(loopback, "claude", "/v1/responses/resp_1", "Authorization", "Bearer "+llmPlaceholder, http.MethodGet, `{"model":"m-a"}`)
		_, err := io.CopyN(io.Discard, resp.Body, int64(len(big)))
		require.NoError(t, err)
	}
	assert.Less(t, heap()-before, int64(32<<20))
}

// linesOf returns the lines logged as msg.
func (f *fixture) linesOf(msg string) (found []map[string]any) {
	for _, l := range f.log.lines(f.t) {
		if l["msg"] == msg {
			found = append(found, l)
		}
	}
	return found
}
