package gateway_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

// listOf returns a JSON list of n times item, after first.
func listOf(n int, item string, first ...string) string {
	for range n {
		first = append(first, item)
	}
	return "[" + strings.Join(first, ",") + "]"
}

func TestLLM_TakesAListUpToItsBoundAndReadsItToItsFirstWrongEntry(t *testing.T) {
	const tooMany, model = "more models, fallbacks or tools", "a fallback model the secret does not allow"
	f, u := denyRemoteTools(t)
	allowed := 0
	for _, c := range []struct {
		what, members string
		status        int
		reason        string
	}{
		{"models at the bound", `"models":` + listOf(100, `"m-a"`), http.StatusOK, ""},
		{"models above it", `"models":` + listOf(101, `"m-a"`), http.StatusBadRequest, tooMany},
		{"fallbacks at the bound", `"fallbacks":` + listOf(100, `{"model":"m-b"}`), http.StatusOK, ""},
		{"fallbacks above it", `"fallbacks":` + listOf(101, `{"model":"m-b"}`), http.StatusBadRequest, tooMany},
		{"a wrong model first", `"fallbacks":` + listOf(101, `7`, `"m-c"`), http.StatusForbidden, model},
		{"tools at the bound", `"tools":` + listOf(10_000, `{"name":"a"}`), http.StatusOK, ""},
		{"tools above it", `"tools":` + listOf(10_001, `{"name":"a"}`), http.StatusBadRequest, tooMany},
		{"a wrong tool first", `"tools":` + listOf(10_001, `{"name":"a"}`, `{"type":"web_search"}`), http.StatusForbidden, "tools asks the model API"},
	} {
		resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, `{"model":"m-a",`+c.members+`}`)
		got := body(t, resp)
		assert.Equal(t, c.status, resp.StatusCode, "%s: %s", c.what, got)
		if c.status == http.StatusOK {
			allowed++
		} else {
			assert.Contains(t, got, c.reason, c.what)
		}
	}
	assert.Len(t, u.sent(), allowed, "no refused body reached the upstream")
}

// An object's keys are compared as they read, however many it has and however each is written.
func TestLLM_RefusesAKeyAnObjectHeldBefore(t *testing.T) {
	f, _ := denyRemoteTools(t)
	for _, n := range []int{2, 8, 9, 40, 500} {
		var keys []string
		for i := range n {
			keys = append(keys, fmt.Sprintf(`"k\"%d":{"k":[]}`, i))
		}
		object := strings.Join(keys, " , ")
		for again, status := range map[string]int{
			`"k":0`:                              http.StatusOK,
			`"k\"":0`:                            http.StatusOK,
			`"k\"0":0`:                           http.StatusBadRequest,
			`"\u006b\u00220":0`:                  http.StatusBadRequest,
			fmt.Sprintf(`"k\"%d":0`, n-1):        http.StatusBadRequest,
			fmt.Sprintf(`"\u006b\"%d" : 0`, n/2): http.StatusBadRequest,
		} {
			for where, form := range map[string]string{
				"the body":           `{"model":"m-a",%s,%s}`,
				"a tool":             `{"model":"m-a","tools":[{"name":"a"},{%s,%s}]}`,
				"a fallback":         `{"model":"m-a","fallbacks":[{"model":"m-a",%s,%s}]}`,
				"a part of messages": `{"model":"m-a","messages":[{"a":{"b":1},"c":[{%s,%s}]}]}`,
			} {
				resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, fmt.Sprintf(form, object, again))
				got := body(t, resp)
				assert.Equal(t, status, resp.StatusCode, "%s with %d keys and %s: %s", where, n, again, got)
			}
		}
	}
}

// waiting starts to take a turn for the workspace id to have a body of size bytes read, and returns a
// channel closed once it has one.
func waiting(ctx context.Context, f *fixture, id string, size int, until <-chan struct{}) <-chan struct{} {
	has := make(chan struct{})
	go f.gw.TakeTurn(ctx, id, size, func() { close(has); <-until })
	return has
}

func isClosed(c <-chan struct{}, within time.Duration) bool {
	select {
	case <-c:
		return true
	case <-time.After(within):
		return false
	}
}

func TestLLM_ReadsAFewBodiesAtOnceAndOneOfAWorkspaceSmallOnesApart(t *testing.T) {
	const soon, short, mib = 5 * time.Second, 50 * time.Millisecond, 1 << 20
	for name, size := range map[string]struct{ body, other int }{"small": {mib, mib + 1}, "larger": {mib + 1, mib}} {
		t.Run(name, func(t *testing.T) {
			f, u := llmBodies(t)
			ctx := t.Context()
			end, endOthers := make(chan struct{}), make(chan struct{})
			require.True(t, isClosed(waiting(ctx, f, workspaceID, size.body, end), soon))
			secondOfIt := waiting(ctx, f, workspaceID, size.body, end)
			assert.False(t, isClosed(secondOfIt, short), "a workspace has one turn")
			for i := range 3 {
				require.True(t, isClosed(waiting(ctx, f, fmt.Sprint("other-", i), size.body, endOthers), soon), "and leaves the others theirs")
			}
			p := f.post(second, size.body)
			p.send(size.body)
			fifth := waiting(ctx, f, "other-4", size.body, end)
			assert.False(t, isClosed(fifth, short), "a fifth waits")
			assert.Empty(t, u.sent(), "and so does a request at the listener")
			apart := f.post(second, size.other)
			apart.send(size.other)
			assert.Equal(t, http.StatusOK, apart.status(), "one of the other size does not")

			done, cancel := context.WithCancel(ctx)
			cancel()
			assert.False(t, f.gw.TakeTurn(done, "other-5", size.body, func() { t.Error("read without a turn") }))

			close(endOthers)
			assert.True(t, isClosed(fifth, soon))
			assert.Equal(t, http.StatusOK, p.status())
			close(end)
			assert.True(t, isClosed(secondOfIt, soon))
		})
	}
}

func TestLLM_RefusesABodyThatIsNotUTF8(t *testing.T) {
	f, u := llmBodies(t)
	for text, status := range map[string]int{"\u00e9": http.StatusOK, "\xe9": http.StatusBadRequest} {
		resp := f.llmSend(loopback, "claude", "X-Api-Key", llmPlaceholder, http.MethodPost, `{"model":"m-a","a":"`+text+`"}`)
		got := body(t, resp)
		assert.Equal(t, status, resp.StatusCode, "%q: %s", text, got)
		if status != http.StatusOK {
			assert.Contains(t, got, "not UTF-8")
		}
	}
	assert.Len(t, u.sent(), 1)
}

// The transport looks at a request's body once more after the last byte, and keeps the connection for
// the next request only when it finds the end there.
func TestLLM_ABodyThatIsFreedEndsWhereItWasReadWholeAndFailsWhereItWasNot(t *testing.T) {
	const sent = "the body"
	whole, free := gateway.SentBody(sent)
	p := make([]byte, len(sent))
	n, _ := whole.Read(p)
	require.Equal(t, sent, string(p[:n]))
	free()
	n, err := whole.Read(p)
	assert.Zero(t, n)
	assert.Equal(t, io.EOF, err)

	part, free := gateway.SentBody(sent)
	n, err = part.Read(p[:3])
	require.NoError(t, err)
	require.Equal(t, 3, n)
	free()
	n, err = part.Read(p)
	assert.Zero(t, n)
	require.Error(t, err)
	assert.NotErrorIs(t, err, io.EOF, "a body cut short does not look like a whole one")
}
