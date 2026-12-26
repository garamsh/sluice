package gateway_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

func pausedTable(provider string, p *egressapi.Pause) egressapi.Table {
	t := llmTable(provider)
	t.Workspaces[0].Bindings[0].Paused = p
	return t
}

func TestLLM_AnswersAPausedKey429InItsAPIsShapeAndSendsNothingOn(t *testing.T) {
	now := time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC)
	for name, tt := range map[string]struct {
		provider   string
		until      time.Time
		retryAfter string
		body       string
	}{
		"anthropic, with an end": {egressapi.LLMAnthropic, now.Add(90*time.Second + time.Millisecond), "91",
			`{"type":"error","error":{"type":"rate_limit_error","message":"the key is paused: over budget"}}`},
		"openai, with no end": {egressapi.LLMOpenAI, time.Time{}, "",
			`{"error":{"type":"rate_limit_error","message":"the key is paused: over budget","param":null,"code":null}}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.setNow(now)
			u := &upstream{answer: jsonAnswer(`{}`)}
			f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
			require.NoError(t, f.gw.SetTable(pausedTable(tt.provider, &egressapi.Pause{Reason: "over budget", Until: tt.until})))

			resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
			assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
			assert.Equal(t, "false", resp.Header.Get("X-Should-Retry"))
			assert.Equal(t, tt.retryAfter, resp.Header.Get("Retry-After"))
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.JSONEq(t, tt.body, body(t, resp))
			assert.Empty(t, u.sent())
			assert.Empty(t, f.dials())
			assert.Equal(t, "the key is paused: over budget", f.waitLine("egress refused")["reason"])

			wrong := f.llmRequest(loopback, "claude", "X-Api-Key", "another", "m-a")
			assert.Equal(t, http.StatusUnauthorized, wrong.StatusCode, "a request with no placeholder is told nothing of the pause")
		})
	}
}

// The answer comes without the body being judged: one no model may be read from, and large, is
// answered 429 all the same.
func TestLLM_AnswersAPausedKeyWithoutJudgingTheBody(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.gw.SetTable(pausedTable(egressapi.LLMAnthropic, &egressapi.Pause{Reason: "over budget"})))
	resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, strings.Repeat("x", 8<<20))
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
}

func TestLLM_UsesAKeyAgainOnceItsPauseEndsOrATableLeavesItOut(t *testing.T) {
	now := time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC)
	f := newFixture(t)
	f.setNow(now)
	u := &upstream{answer: jsonAnswer(`{}`)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	status := func() int { return f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a").StatusCode }

	require.NoError(t, f.gw.SetTable(pausedTable(egressapi.LLMAnthropic, &egressapi.Pause{Reason: "r", Until: now.Add(time.Minute)})))
	assert.Equal(t, http.StatusTooManyRequests, status())
	f.setNow(now.Add(time.Minute))
	assert.Equal(t, http.StatusOK, status(), "its end has come")

	require.NoError(t, f.gw.SetTable(pausedTable(egressapi.LLMAnthropic, &egressapi.Pause{Reason: "r"})))
	assert.Equal(t, http.StatusTooManyRequests, status())
	require.NoError(t, f.gw.SetTable(pausedTable(egressapi.LLMAnthropic, nil)))
	assert.Equal(t, http.StatusOK, status(), "the table leaves it out")
}

// A pause ends no answer already under way.
func TestSetTable_CarriesOnAnAnswerWhoseKeyIsPaused(t *testing.T) {
	f := newFixture(t)
	carries := f.streamed()
	require.NoError(t, f.gw.SetTable(pausedTable(egressapi.LLMAnthropic, &egressapi.Pause{Reason: "r"})))
	assert.True(t, carries())
}
