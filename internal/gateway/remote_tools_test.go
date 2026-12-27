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

// claudeCodeBody has the fields Claude Code 2.1.354 sends, and the blocks a session of it adds: a
// tool found by its own tool search, a changed tool set, an image, and calls whose input reads like
// what the gateway looks for.
const claudeCodeBody = `{"model":"m-a","max_tokens":128000,"stream":true,"metadata":{"user_id":"u"},
"thinking":{"type":"adaptive","display":"omitted"},"output_config":{"effort":"medium"},
"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]},"tool_choice":{"type":"auto"},
"system":[{"type":"text","text":"s","cache_control":{"type":"ephemeral"}}],
"tools":[{"name":"Bash","description":"d","input_schema":{"type":"object","properties":{"url":{"type":"url"},"tools":{"type":"array"}}}},
{"name":"ToolSearch","description":"d","input_schema":{"type":"object"}},{"name":"mcp__x__y","description":"d","input_schema":{"type":"object"},"defer_loading":true}],
"messages":[{"role":"user","content":[{"type":"text","text":"mcp_servers"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]},
{"role":"system","content":[{"type":"text","text":"t"},{"type":"tool_addition","tool":{"type":"tool_reference","name":"mcp__x__y"}}]},
{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"s"},{"type":"tool_use","id":"1","name":"ToolSearch",
"input":{"type":"url","url":"https://x.example","tools":[{"type":"web_search_20250305"}],"image_url":"https://x.example","a":1,"A":2}}]},
{"role":"user","content":[{"type":"tool_result","tool_use_id":"1","content":[{"type":"tool_reference","tool_name":"mcp__x__y"}]}]}]}`

func denyRemoteTools(t *testing.T) (*fixture, *upstream) {
	t.Helper()
	f := newFixture(t)
	u := &upstream{answer: jsonAnswer(`{}`)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	require.NoError(t, f.gw.SetTable(routeTable(egressapi.LLM{Provider: egressapi.LLMAnthropic, RemoteTools: egressapi.RemoteToolsDeny}, "")))
	return f, u
}

func TestLLM_CarriesABodyWhoseToolsTheClientRunsUnchangedWhenRemoteToolsAreDenied(t *testing.T) {
	f, u := denyRemoteTools(t)
	bodies := map[string]string{
		"a Claude Code session": claudeCodeBody,
		"the client's tools of the Anthropic protocol": `{"model":"m-a","tools":[{"type":"custom","name":"a"},{"type":null,"name":"b"},{"type":"bash_20250124"},
			{"type":"text_editor_20250728"},{"type":"computer_20251124"},{"type":"computer_toolset_20260801"},{"type":"memory_20250818"},
			{"type":"browser_toolset_20260801"},{"type":"wait_20261101"},{"type":"bash_20990101"}]}`,
		"function tools and files by value": `{"model":"m-a","tools":[{"type":"function","function":{"name":"f"}}],"store":false,"prompt":"text",
			"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AA"}},{"type":"file","file":{"file_data":"AAAA"}}]}]}`,
		"fields that ask for nothing": `{"model":"m-a","mcp_servers":[],"plugins":[],"container":null,"background":false,"tools":null}`,
		"a client's tool defined in a message": `{"model":"m-a","messages":[{"role":"system","content":[{"type":"tool_addition",
			"tool":{"type":"tool_definition","definition":{"name":"a","input_schema":{"type":"object"}}}}]}]}`,
	}
	for what, b := range bodies {
		resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, b)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %s", what, body(t, resp))
		assert.Equal(t, b, u.bodies[len(u.bodies)-1], "%s: the body goes on as it was sent", what)
	}
}

func TestLLM_RefusesABodyThatAsksTheModelAPIToRunSomethingOnlyWhenRemoteToolsAreDenied(t *testing.T) {
	const canary = "CONTENT-of-the-field"
	message := func(block string) string { return `"messages":[{"role":"user","content":[` + block + `]}]` }
	cases := map[string][]string{
		"mcp_servers":        {`"mcp_servers":[{"type":"url","url":"https://x.example/` + canary + `","name":"x"}]`},
		"plugins":            {`"plugins":[{"id":"web"}]`},
		"container":          {`"container":"c_1"`, `"container":{"skills":[]}`},
		"thread":             {`"thread":{"type":"create"}`},
		"deferred_tools":     {`"deferred_tools":{"protocol":"v1"}`},
		"web_search_options": {`"web_search_options":{}`},
		"background":         {`"background":true`},
		"store":              {`"store":true`},
		"conversation":       {`"conversation":"conv_1"`},
		"prompt":             {`"prompt":{"id":"pmpt_1"}`},
		"tools": {
			`"tools":[{"type":"web_search_20250305","name":"web_search"}]`, `"tools":[{"name":"a"},{"type":"web_fetch_20260318"}]`,
			`"tools":[{"type":"code_execution_20260521"}]`, `"tools":[{"type":"advisor_20260301","model":"m-a"}]`,
			`"tools":[{"type":"mcp_toolset","mcp_server_name":"x"}]`, `"tools":[{"type":"tool_search_tool_bm25"}]`,
			`"tools":[{"type":"openrouter:web_search"}]`, `"tools":[{"type":"web_search"}]`, `"tools":[{"type":"mcp","server_url":"https://x.example"}]`,
			`"tools":[{"type":"not_known_yet"}]`, `"tools":[{"type":"bash_20250124x"}]`, `"tools":[{"type":"xbash_20250124"}]`,
			`"tools":[{"type":7}]`, `"tools":["web_search"]`, `"tools":{"type":"custom"}`,
		},
		"messages": {
			message(`{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"web_search_20250305"}}}`),
			message(`{"type":"compaction","tool_changes":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"mcp_toolset"}}}]}`),
			message(`{"type":"image","source":{"type":"url","url":"https://x.example/` + canary + `"}}`),
			message(`{"type":"tool_result","content":[{"type":"document","source":{"url":"https://x.example/","type":"url"}}]}`),
			message(`{"type":"image_url","image_url":{"url":"https://x.example/"}}`),
			message(`{"type":"file","file":{"file_data":"https://x.example/"}}`),
			message(strings.Repeat("[", 200) + strings.Repeat("]", 200)),
		},
		"input": {
			`"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search"}]}]`,
			`"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://x.example/"}]}]`,
			`"input":[{"role":"user","content":[{"type":"input_file","file_url":"https://x.example/"}]}]`,
		},
	}
	f, u := denyRemoteTools(t)
	// A line counts one minute, which the requests are all to be in.
	now := time.Now()
	f.setNow(now)
	n := 0
	for field, members := range cases {
		for _, m := range members {
			n++
			resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, `{"model":"m-a",`+m+`}`)
			got := body(t, resp)
			assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%s: %s", m, got)
			assert.Contains(t, got, "the request's "+field+" asks the model API", m)
			assert.NotContains(t, got, canary)
		}
	}
	assert.Empty(t, u.sent(), "no refused body reached the upstream")
	assert.NotContains(t, f.log.String(), canary, "no log line holds a field's content")
	f.setNow(now.Add(time.Minute))
	assert.EqualValues(t, n, f.usageLine("m-a")["refused"], "each is counted refused")

	for _, allow := range []string{"", egressapi.RemoteToolsAllow} {
		require.NoError(t, f.gw.SetTable(routeTable(egressapi.LLM{Provider: egressapi.LLMAnthropic, RemoteTools: allow}, "")))
		for _, members := range cases {
			for _, m := range members {
				resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, `{"model":"m-a",`+m+`}`)
				assert.Equal(t, http.StatusOK, resp.StatusCode, "control: remoteTools %q carries %s", allow, m)
			}
		}
	}
}

func TestLLM_RefusesABodyWhoseToolsCouldReadOtherwiseUpstreamWhenRemoteToolsAreDenied(t *testing.T) {
	f, u := denyRemoteTools(t)
	for _, m := range []string{
		`"Tools":[{"type":"web_search_20250305"}]`,
		`"MCP_servers":[]`,
		`"tools":[{"type":"web_search_20250305","type":"custom"}]`,
		`"tools":[{"Type":"web_search_20250305"}]`,
		`"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","type":"base64","url":"https://x.example/"}}]}]`,
		`"messages":[{"role":"user","content":[],"content":[{"type":"text","text":"a"}]}]`,
		`"messages":[{"role":"user","content":[{"type":"tool_addition","tool":{"Definition":{"type":"web_search_20250305"}}}]}]`,
	} {
		resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, `{"model":"m-a",`+m+`}`)
		got := body(t, resp)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "%s: %s", m, got)
		assert.Contains(t, got, "more than once or under another case", m)
	}
	assert.Empty(t, u.sent())
}
