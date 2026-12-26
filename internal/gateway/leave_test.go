package gateway_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/provider/brokertest"
)

// slowDestination answers once answer is closed, with the length of the body it was sent, and says
// on came that a request's headers came and on gone that the gateway closed the connection first. It
// ends with the test.
type slowDestination struct {
	t          *testing.T
	came, gone chan struct{}
	answer     chan struct{}
}

func newSlowDestination(t *testing.T) *slowDestination {
	return &slowDestination{t: t, came: make(chan struct{}, 1), gone: make(chan struct{}, 1), answer: make(chan struct{})}
}

func (d *slowDestination) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.came <- struct{}{}
	stop := context.AfterFunc(d.t.Context(), func() { _ = http.NewResponseController(w).SetReadDeadline(time.Now()) })
	defer stop()
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil {
		d.gone <- struct{}{}
		return
	}
	select {
	case <-d.answer:
		_, _ = fmt.Fprint(w, "read ", n)
	case <-r.Context().Done():
		d.gone <- struct{}{}
	case <-d.t.Context().Done():
	}
}

const whole, part = "Content-Length: 4\r\n\r\nabcd", "Content-Length: 4\r\n\r\nab"

func plainRequest(rest string) string {
	return "POST http://api.example.com/x HTTP/1.1\r\nHost: api.example.com\r\n" + rest
}

func TestForward_EndsARequestWhoseWorkspaceClosedAndNotOneThatEndedItsSideAlone(t *testing.T) {
	abort := func(c net.Conn) error {
		if err := c.(*net.TCPConn).SetLinger(0); err != nil {
			return err
		}
		return c.Close()
	}
	endSide := func(c net.Conn) error { return c.(interface{ CloseWrite() error }).CloseWrite() }
	for name, tt := range map[string]struct {
		socket bool
		body   string
		leave  func(net.Conn) error
		goesOn bool
	}{
		"it closes within its body":                {false, part, net.Conn.Close, false},
		"it ends its side within its body":         {false, part, endSide, false},
		"it resets the connection while it waits":  {false, whole, abort, false},
		"it closes its socket while it waits":      {true, whole, net.Conn.Close, false},
		"it ends its side while it waits":          {false, whole, endSide, true},
		"it ends its socket's side while it waits": {true, whole, endSide, true},
		"it waits": {false, whole, func(net.Conn) error { return nil }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			d := newSlowDestination(t)
			srv := httptest.NewServer(d)
			t.Cleanup(srv.Close)
			f.target = srv.Listener.Addr().String()
			f.names["api.example.com"] = []netip.Addr{publicAddr}
			id, network, addr := workspaceID, "tcp", ""
			if tt.socket {
				ws := socketWorkspace(socketDir(t), wsA, "api.example.com:80")
				require.NoError(t, f.gw.SetTable(socketTable(ws)))
				id, network, addr = wsA, "unix", ws.Socket
			} else {
				require.NoError(t, f.gw.SetTable(table("api.example.com:80")))
				addr = f.gatewayAddr()
			}
			c, err := net.Dial(network, addr)
			require.NoError(t, err)
			defer func() { _ = c.Close() }()
			require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
			_, err = io.WriteString(c, plainRequest(tt.body))
			require.NoError(t, err)
			require.True(t, isClosed(d.came, 5*time.Second), "the request reaches the destination")
			require.NoError(t, tt.leave(c))
			if !tt.goesOn {
				assert.True(t, isClosed(d.gone, 5*time.Second), "the destination's side ends")
				f.waitHeld(id, 0)
				assert.Contains(t, f.waitLine("egress refused")["reason"], "the workspace closed the connection")
				return
			}
			assert.False(t, isClosed(d.gone, 300*time.Millisecond), "the request goes on")
			assert.Equal(t, 1, f.held(id))
			close(d.answer)
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			require.NoError(t, err)
			assert.Equal(t, "read 4", body(t, resp))
		})
	}
}

func TestIntercept_EndsARequestWhoseWorkspaceClosedWithinItsBody(t *testing.T) {
	const host = "api.github.com"
	f, _ := secretFixture(t, []string{host}, secret{Value: value})
	d := newSlowDestination(t)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.serveTLSWith(is, host, d)
	c := f.tlsInside(host)
	_, err := io.WriteString(c, "POST /x HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: GH_TOKEN\r\n"+part)
	require.NoError(t, err)
	<-d.came
	assert.Equal(t, 1, f.held(workspaceID), "control: it is held until then")
	require.NoError(t, c.Close())
	assert.True(t, isClosed(d.gone, 5*time.Second))
	f.waitHeld(workspaceID, 0)
}

// proved starts a POST of size bytes to api.github.com, with a token bound to a proof key, and sends
// all but the last left of its body.
func (f *fixture) proved(size, left int) (net.Conn, func() *http.Response) {
	c := f.tlsInside("api.github.com")
	_, err := fmt.Fprintf(c, "POST /x HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: GH_TOKEN\r\nContent-Length: %d\r\n\r\n%s", size, strings.Repeat("a", size-left))
	require.NoError(f.t, err)
	return c, func() *http.Response {
		_, err := io.WriteString(c, strings.Repeat("a", left))
		require.NoError(f.t, err)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		require.NoError(f.t, err)
		return resp
	}
}

func TestGateway_SendsAgainOnlyABodyItsWorkspaceMayHaveHeld(t *testing.T) {
	const size = 100 << 10
	u := &nonceUpstream{status: http.StatusUnauthorized, always: true}
	f, _ := nonceFixture(t, u, func(c *gateway.Config) { c.MaxLLMBodies = 300 << 10 })
	ask := func() (sent int) {
		_, end := f.proved(size, 1)
		before, _ := u.seen()
		assert.Equal(t, http.StatusUnauthorized, end().StatusCode)
		claims, bodies := u.seen()
		for _, b := range bodies[len(before):] {
			assert.Len(t, b, size, "the body goes whole")
		}
		return len(claims) - len(before)
	}
	held := func(least int) func() bool {
		return func() bool { n := f.gw.HeldBodies(workspaceID); return least > 0 && n >= least || n == least }
	}
	assert.Equal(t, 2, ask(), "control: it is sent again while the workspace holds no other")
	require.Eventually(t, held(0), 5*time.Second, time.Millisecond)

	_, end := f.proved(250<<10, 1)
	require.Eventually(t, held(250<<10), 5*time.Second, time.Millisecond)
	assert.Equal(t, 1, ask(), "and once when the workspace has as much held as it may")
	end()
	require.Eventually(t, held(0), 5*time.Second, time.Millisecond, "each gives its bytes back")
	assert.Equal(t, 2, ask())
}

func TestGateway_WaitsABoundedTimeForABodyItHoldsToSendAgain(t *testing.T) {
	const wait = 300 * time.Millisecond
	u := &nonceUpstream{status: http.StatusUnauthorized, nonce: 1}
	f, _ := nonceFixture(t, u, func(c *gateway.Config) { c.LLMBodyTimeout = wait })
	c, _ := f.proved(100, 1)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusRequestTimeout, resp.StatusCode)
	f.waitHeld(workspaceID, 0)
	assert.Zero(t, f.gw.HeldBodies(workspaceID))

	const large = 2 << 20
	_, end := f.proved(large, 1)
	time.Sleep(2 * wait)
	assert.Equal(t, http.StatusUnauthorized, end().StatusCode, "one too large to be held may take longer")
	_, bodies := u.seen()
	require.Len(t, bodies, 1)
	assert.Len(t, bodies[0], large, "and goes whole")
}

func TestGateway_GivesTheBytesOfAProvedBodyBackWhenItsRequestIsRefused(t *testing.T) {
	f := provedTo(t, http.NotFoundHandler())
	_, end := f.proved(100, 1)
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) > 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, f.gw.SetTable(table("api.github.com")))
	assert.Equal(t, http.StatusForbidden, end().StatusCode)
	assert.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) == 0 }, 5*time.Second, time.Millisecond)
}

func TestGateway_EndsAProvedRequestWhoseWorkspaceClosedWithinABodyItDoesNotHold(t *testing.T) {
	d := newSlowDestination(t)
	f := provedTo(t, d)
	c, _ := f.proved(2<<20, 1)
	<-d.came
	require.NoError(t, c.Close())
	assert.True(t, isClosed(d.gone, 5*time.Second))
	f.waitHeld(workspaceID, 0)
	assert.Zero(t, f.gw.HeldBodies(workspaceID))
}

func TestGateway_GivesTheBytesOfAProvedBodyBackOnceItsAnswerBegins(t *testing.T) {
	end := make(chan struct{})
	f := provedTo(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-end
	}))
	_, finish := f.proved(100, 1)
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) > 0 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, http.StatusOK, finish().StatusCode)
	assert.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) == 0 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, 1, f.held(workspaceID), "while the answer still comes")
	close(end)
}

// provedTo is a fixture whose broker binds its tokens to a proof key, with the destination h.
func provedTo(t *testing.T, h http.Handler) *fixture {
	f, _ := brokerFixture(t, &brokertest.Server{Answer: dpopAnswer}, false, []string{"api.github.com"}, "api.github.com")
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.serveTLSWith(is, "api.github.com", h)
	return f
}

// The destination asks for the first request again once it has read it, and begins to answer the
// second before it reads its body.
func TestGateway_SendsABodyWholeTheSecondTimeWhenItsAnswerBeginsFirst(t *testing.T) {
	const size = 1 << 20
	requests, read := make(chan struct{}, 2), make(chan struct{})
	f := provedTo(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- struct{}{}
		if len(requests) == 1 {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("DPoP-Nonce", "n-1")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rc := http.NewResponseController(w)
		assert.NoError(t, rc.EnableFullDuplex())
		assert.NoError(t, rc.Flush())
		<-read
		assert.NoError(t, rc.SetReadDeadline(time.Now().Add(5*time.Second)))
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprint(w, "read ", n)
	}))
	_, end := f.proved(size, 1)
	resp := end()
	close(read)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Len(t, requests, 2)
	assert.Equal(t, fmt.Sprint("read ", size), body(t, resp))
}

// filled starts a POST of the body to api.github.com, a secret's host that is put in the body, and
// sends all but its last byte.
func (f *fixture) filled(body string) func() *http.Response {
	c := f.tlsInside("api.github.com")
	last := len(body) - 1
	_, err := fmt.Fprintf(c, "POST /x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: %d\r\n\r\n%s", len(body), body[:last])
	require.NoError(f.t, err)
	return func() *http.Response {
		_, _ = io.WriteString(c, body[last:])
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		require.NoError(f.t, err)
		return resp
	}
}

// bodySecret is a fixture whose workspace binds GH_TOKEN to a secret put in a body, too.
func bodySecret(t *testing.T, conf func(*gateway.Config)) *fixture {
	f := newFixtureIn(t, t.TempDir(), conf)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	f.serveEchoTLS(is, "api.github.com")
	require.NoError(t, f.gw.SetTable(secretTable([]string{"api.github.com"}, secret{Value: value, Body: true})))
	return f
}

func TestGateway_BoundsTheBodiesItPutsASecretIn(t *testing.T) {
	f := bodySecret(t, func(c *gateway.Config) { c.MaxLLMBodies = 300 << 10 })
	none := func() bool { return f.gw.HeldBodies(workspaceID) == 0 }
	large, small := strings.Repeat("a", 250<<10), strings.Repeat("a", 100<<10)
	first := f.filled(large)
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) >= len(large) }, 5*time.Second, time.Millisecond)
	resp := f.filled(small)()
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Contains(t, body(t, resp), "as many bytes of bodies as they may")
	f.gw.LogLimited()
	assert.Len(t, f.limitedLines(), 1)
	assert.Equal(t, http.StatusOK, first().StatusCode, "the one under way goes on")
	require.Eventually(t, none, 5*time.Second, time.Millisecond, "and gives its bytes back")
	assert.Equal(t, http.StatusOK, f.filled(small)().StatusCode, "control: it goes when the workspace holds no other")
	require.Eventually(t, none, 5*time.Second, time.Millisecond)
}

func TestGateway_CountsWhatASecretAddsToABody(t *testing.T) {
	f := bodySecret(t, func(c *gateway.Config) { c.MaxLLMBodies = 400 << 10 })
	first := f.filled(strings.Repeat("a", 200<<10))
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) >= 200<<10 }, 5*time.Second, time.Millisecond)
	const n = 7 << 10
	for placeholder, status := range map[string]int{"GH_TOKEN": http.StatusTooManyRequests, "GH_OTHER": http.StatusOK} {
		assert.Equal(t, status, f.filled(strings.Repeat(placeholder, n))().StatusCode, placeholder)
	}
	assert.Equal(t, http.StatusOK, first().StatusCode)
}

func TestGateway_WaitsABoundedTimeForABodyItPutsASecretIn(t *testing.T) {
	f := bodySecret(t, func(c *gateway.Config) { c.LLMBodyTimeout = 300 * time.Millisecond })
	c := f.tlsInside("api.github.com")
	_, err := io.WriteString(c, "POST /x HTTP/1.1\r\nHost: api.github.com\r\n"+part)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusRequestTimeout, resp.StatusCode)
	f.waitHeld(workspaceID, 0)
	assert.Zero(t, f.gw.HeldBodies(workspaceID))
}

func TestGateway_GivesTheBytesOfABodyItPutASecretInBackOnceItsAnswerBegins(t *testing.T) {
	end := make(chan struct{})
	f, _ := secretFixture(t, []string{"api.github.com"}, secret{Value: value, Body: true})
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.serveTLSWith(is, "api.github.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-end
	}))
	defer close(end)
	finish := f.filled("GH_TOKEN")
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) > 0 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, http.StatusOK, finish().StatusCode)
	assert.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) == 0 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, 1, f.held(workspaceID), "while the answer still comes")
}
