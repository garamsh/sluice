package gateway_test

import (
	"io"
	"net/http"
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
	send(http.MethodPost, "/v1/responses")
	require.Eventually(t, func() bool { return len(f.linesOf("egress llm")) == 6 }, 5*time.Second, 10*time.Millisecond)

	f.setNow(time.Date(2026, 12, 13, 10, 1, 30, 0, time.UTC))
	l := f.usageLine("m-a")
	assert.EqualValues(t, 1, l["requests"])
	assert.EqualValues(t, 36, l["inputTokens"])
	assert.EqualValues(t, 87, l["outputTokens"])
	assert.EqualValues(t, 0, l["unreadRequests"])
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
