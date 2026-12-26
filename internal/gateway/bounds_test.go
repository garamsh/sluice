package gateway_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/provider/brokertest"
)

// tlsInside opens a CONNECT to host and TLS inside it that trusts the workspace's CA.
func (f *fixture) tlsInside(host string) *tls.Conn {
	pem, ok := f.gw.Authority(workspaceID)
	require.True(f.t, ok)
	pool := x509.NewCertPool()
	require.True(f.t, pool.AppendCertsFromPEM(pem))
	resp, c, _ := f.send(connectTo(host + ":443"))
	require.Equal(f.t, http.StatusOK, resp.StatusCode)
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12})
	require.NoError(f.t, tc.Handshake())
	return tc
}

// A connection to the secret's host is open, and the request on it under way, when a table takes the
// binding away or changes the secret; the host stays the workspace's.
func TestSetTable_PutsInNoSecretItTookAwayOrChangedOnAConnectionThatIsOpen(t *testing.T) {
	const host = "api.github.com"
	head := "POST /x HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: GH_TOKEN\r\nContent-Length: 4\r\n\r\n"
	for _, inBody := range []bool{false, true} {
		for name, tt := range map[string]struct {
			next egressapi.Table
			want int
		}{
			"the binding is gone":  {table(host), http.StatusForbidden},
			"its value is another": {secretTable([]string{host}, secret{Value: marker + "new", Body: inBody}), http.StatusForbidden},
			"its path is narrower": {secretTable([]string{host}, secret{Value: value, Body: inBody, PathPrefix: "/other"}), http.StatusForbidden},
			"nothing changes":      {secretTable([]string{host}, secret{Value: value, Body: inBody}), http.StatusOK},
		} {
			t.Run(fmt.Sprintf("%s, the body is read first: %v", name, inBody), func(t *testing.T) {
				f, hits := secretFixture(t, []string{host}, secret{Value: value, Body: inBody})
				c := f.tlsInside(host)
				first, rest := "", head+"abcd"
				if inBody {
					first, rest = head+"ab", "cd"
				}
				_, err := io.WriteString(c, first)
				require.NoError(t, err)
				require.NoError(t, f.gw.SetTable(tt.next))
				_, err = io.WriteString(c, rest)
				require.NoError(t, err)
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				require.NoError(t, err)
				assert.Equal(t, tt.want, resp.StatusCode)
				if tt.want == http.StatusOK {
					assert.Contains(t, body(t, resp), marker, "control: the value goes in")
				} else {
					assert.Contains(t, body(t, resp), "no longer binds")
					assert.Zero(t, hits.Load(), "the destination is sent nothing")
				}
			})
		}
	}
}

// The destination asks for the request again with a nonce, and a table takes the binding away before
// it is sent again.
func TestSetTable_ProvesNoTokenAgainWhoseBindingItTookAway(t *testing.T) {
	for _, taken := range []bool{false, true} {
		u := &nonceUpstream{status: http.StatusUnauthorized, nonce: 1}
		f, _ := nonceFixture(t, u)
		is := newIssuer(t)
		f.roots.AddCert(is.cert)
		f.serveTLSWith(is, "api.github.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if taken {
				assert.NoError(t, f.gw.SetTable(table("api.github.com")))
			}
			u.ServeHTTP(w, r)
		}))
		status, _, _ := do(t, f.client(), newRequest(t, http.MethodPost, "https://api.github.com/x", "a", "Authorization", "GH_TOKEN"))
		claims, _ := u.seen()
		if taken {
			assert.Equal(t, http.StatusForbidden, status)
			assert.Len(t, claims, 1)
		} else {
			assert.Equal(t, http.StatusOK, status, "control: it is sent again")
			assert.Len(t, claims, 2)
		}
	}
}

// The token was issued for a principal the workspace no longer has.
func TestSetTable_PutsInNoTokenOfAPrincipalItChanged(t *testing.T) {
	f, hits := brokerFixture(t, &brokertest.Server{}, false, []string{"api.github.com"}, "api.github.com")
	c := f.tlsInside("api.github.com")
	next := brokerTable([]string{"api.github.com"}, "api.github.com")
	next.Workspaces[0].Principal = "bot:bob"
	require.NoError(t, f.gw.SetTable(next))
	_, err := io.WriteString(c, "GET /x HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: GH_TOKEN\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Zero(t, hits.Load())
}

// A neighbour of the host's at a public address is reached by the workspace's internal alone.
func TestSetTable_EndsAConnectionThatNeededInternalWhenItIsTakenAwayAndNoOther(t *testing.T) {
	near, far := netip.MustParseAddr("2a01:4f8:1:2::6"), netip.MustParseAddr("2a01:4f8:1:3::6")
	for name, tt := range map[string]struct {
		at     netip.Addr
		goesOn bool
	}{"on the host's network": {near, false}, "beyond it": {far, true}} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) {
				c.HostAddrs = func() ([]netip.Prefix, error) {
					return []netip.Prefix{netip.MustParsePrefix("2a01:4f8:1:2::5/64")}, nil
				}
			})
			f.names[inside] = []netip.Addr{tt.at}
			internal := internalTable([]string{inside + ":443"}, inside)
			require.NoError(t, f.gw.SetTable(internal))
			first := f.tunnelled(inside + ":443")
			require.NoError(t, f.gw.SetTable(with(internal, egressapi.Workspace{ID: wsB, Source: second})))
			require.True(t, first(), "control: a table that keeps internal keeps it")
			carries := f.tunnelled(inside + ":443")
			require.NoError(t, f.gw.SetTable(table(inside)))
			assert.Equal(t, tt.goesOn, carries())
		})
	}
}

// Of 60 descriptors the workspaces have 10 places, and one has 5, for its connections and its queries
// together.
func TestHeld_AWorkspacesConnectionsAndQueriesTogetherAreHalfOfAll(t *testing.T) {
	d := newDNS(t, func(c *gateway.Config) {
		c.Files = 60
		c.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if strings.HasPrefix(host, "slow") {
				<-ctx.Done()
			}
			return []netip.Addr{publicAddr}, nil
		}
	})
	require.NoError(t, d.gw.SetTable(with(table("*.example.net"), egressapi.Workspace{ID: wsB, Source: second, Hosts: []string{"*.example.net"}})))
	for range 3 {
		dialFrom(t, loopback, d.gatewayAddr())
	}
	d.waitHeld(workspaceID, 3)
	c, err := net.Dial("udp", d.udpAddr())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	for i := range 2 {
		b, err := new(dns.Msg).SetQuestion(fmt.Sprintf("slow%d.example.net.", i), dns.TypeA).Pack()
		require.NoError(t, err)
		_, err = c.Write(b)
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool { _, n := d.gw.Held(workspaceID); return n == 2 }, 5*time.Second, time.Millisecond)

	assert.Equal(t, dns.RcodeServerFailure, d.ask("udp", "one.example.net", dns.TypeA).Rcode, "a third query is above the half")
	assert.True(t, ended(t, dialFrom(t, loopback, d.gatewayAddr())), "and so is a fourth connection")
	for range 4 {
		dialFrom(t, second, d.gatewayAddr())
	}
	d.waitHeld(wsB, 4)
	other := &dns.Client{Net: "udp", Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: second.AsSlice()}}}
	r, _, err := other.Exchange(new(dns.Msg).SetQuestion("one.example.net.", dns.TypeA), d.udpAddr())
	require.NoError(t, err)
	assert.Len(t, r.Answer, 1, "another workspace has the other half")
}

func TestHeld_ATunnelOneSideOfWhichEndedWaitsShortlyAndOnlyWhileNothingIsCarried(t *testing.T) {
	const short, beat, beats = 600 * time.Millisecond, 100 * time.Millisecond, 15
	silent := func(net.Conn) { <-t.Context().Done() }
	for name, tt := range map[string]struct {
		far func(net.Conn)
		// near is what the workspace does, and returns whether it saw what it should.
		near func(*net.TCPConn, *bufio.Reader) bool
		held int
	}{
		"the workspace is gone and the destination heeds no end": {silent, func(c *net.TCPConn, _ *bufio.Reader) bool { return c.Close() == nil }, 0},
		"the destination ended and the workspace heeds no end":   {func(net.Conn) {}, func(*net.TCPConn, *bufio.Reader) bool { return true }, 0},
		"the workspace ended its side and still receives": {func(c net.Conn) {
			_, _ = io.Copy(io.Discard, c)
			for range beats {
				time.Sleep(beat)
				_, _ = io.WriteString(c, ".")
			}
		}, func(c *net.TCPConn, r *bufio.Reader) bool {
			_ = c.CloseWrite()
			n, err := io.Copy(io.Discard, r)
			return n == beats && err == nil
		}, 0},
		"neither side ended": {silent, func(*net.TCPConn, *bufio.Reader) bool { time.Sleep(2 * short); return true }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.HalfClosedTimeout = short })
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer func() { _ = l.Close() }()
			go func() {
				if c, err := l.Accept(); err == nil {
					tt.far(c)
					_ = c.Close()
				}
			}()
			f.target = l.Addr().String()
			f.names["api.example.com"] = []netip.Addr{publicAddr}
			require.NoError(t, f.gw.SetTable(table("api.example.com")))
			resp, c, br := f.send(connectTo("api.example.com:443"))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.True(t, tt.near(c.(*net.TCPConn), br))
			f.waitHeld(workspaceID, tt.held)
		})
	}
}

// posting is a request to the LLM listener whose body of size bytes is sent in parts.
type posting struct {
	t *testing.T
	net.Conn
	left int
}

// post starts a request from the address from, whose body is size bytes that name the model m-a.
func (f *fixture) post(from netip.Addr, size int) *posting {
	const model = `{"model":"m-a","messages":[]}`
	c := dialFrom(f.t, from, f.llmListeners[0].Addr().String())
	_, err := fmt.Fprintf(c, "POST /llm/claude/v1/messages HTTP/1.1\r\nHost: x\r\nX-Api-Key: %s\r\nContent-Length: %d\r\n\r\n%s", llmPlaceholder, size, model)
	require.NoError(f.t, err)
	return &posting{f.t, c, size - len(model)}
}

// send sends n bytes more of the body, or all that is left when n is above it.
func (p *posting) send(n int) {
	n = min(n, p.left)
	_, err := io.WriteString(p.Conn, strings.Repeat(" ", n))
	require.NoError(p.t, err)
	p.left -= n
}

// status is the answer's.
func (p *posting) status() int {
	resp, err := http.ReadResponse(bufio.NewReader(p.Conn), nil)
	require.NoError(p.t, err)
	return resp.StatusCode
}

// llmBodies is a fixture with a model API that answers at once, and two workspaces bound to it.
func llmBodies(t *testing.T, conf ...func(*gateway.Config)) (*fixture, *upstream) {
	f := newFixtureIn(t, t.TempDir(), conf...)
	u := &upstream{answer: jsonAnswer(`{}`)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	tb := llmTable(egressapi.LLMAnthropic)
	require.NoError(t, f.gw.SetTable(with(tb, egressapi.Workspace{ID: wsB, Source: second, Hosts: tb.Workspaces[0].Hosts, Bindings: tb.Workspaces[0].Bindings})))
	return f, u
}

func TestLLM_BoundsTheBodiesOfAWorkspaceTogetherButNotTheOneThatIsAlone(t *testing.T) {
	const mib = 1 << 20
	f, u := llmBodies(t, func(c *gateway.Config) { c.MaxLLMBodies = 4 * mib })
	alone := f.post(loopback, 32*mib)
	alone.send(32 * mib)
	assert.Equal(t, http.StatusOK, alone.status(), "the largest body goes when it is alone, above the bound")
	assert.Equal(t, 1, len(u.sent()))
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) == 0 }, 5*time.Second, time.Millisecond)

	first := f.post(loopback, 3*mib)
	first.send(3*mib - 100)
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) >= 3*mib }, 5*time.Second, time.Millisecond)
	above := f.post(loopback, 2*mib)
	above.send(2 * mib)
	assert.Equal(t, http.StatusTooManyRequests, above.status())
	f.gw.LogLimited()
	require.Len(t, f.limitedLines(), 1)
	other := f.post(second, 2*mib)
	other.send(2 * mib)
	assert.Equal(t, http.StatusOK, other.status(), "another workspace's goes")
	first.send(100)
	assert.Equal(t, http.StatusOK, first.status(), "the one under way goes on")

	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) == 0 }, 5*time.Second, time.Millisecond)
	again := f.post(loopback, 2*mib)
	again.send(2 * mib)
	assert.Equal(t, http.StatusOK, again.status(), "and one that ended leaves its bytes")
}

// limitedCount has the gateway log what waits, and returns how many the log's lines count.
func (f *fixture) limitedCount() int {
	f.gw.LogLimited()
	counted := 0.0
	for _, l := range f.limitedLines() {
		n, _ := l["count"].(float64)
		counted += n
	}
	return int(counted)
}

// Many requests at once cannot each be the one that is alone.
func TestLLM_CountsOnlyOneOfTheBodiesThatComeTogetherAsAlone(t *testing.T) {
	f, _ := llmBodies(t, func(c *gateway.Config) { c.MaxLLMBodies = 1 })
	var all []*posting
	for range 20 {
		all = append(all, f.post(loopback, 1<<10))
	}
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) > 0 && f.limitedCount() == len(all)-1 }, 5*time.Second, 10*time.Millisecond)
	answers := map[int]int{}
	for _, p := range all {
		p.send(1 << 10)
		answers[p.status()]++
	}
	assert.Equal(t, map[int]int{http.StatusOK: 1, http.StatusTooManyRequests: len(all) - 1}, answers)
}

func TestLLM_GivesABodysBytesBackOnceItIsSentWhileTheAnswerStillComes(t *testing.T) {
	f, u := llmBodies(t)
	more := make(chan struct{})
	u.answer = func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, "{")
		w.(http.Flusher).Flush()
		<-more
	}
	defer close(more)
	p := f.post(loopback, 1<<20)
	p.send(1 << 20)
	assert.Equal(t, http.StatusOK, p.status())
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) == 0 }, 5*time.Second, time.Millisecond)
}

func TestLLM_GivesTheBytesOfARefusedBodyBack(t *testing.T) {
	f, u := llmBodies(t)
	other := llmTable(egressapi.LLMAnthropic)
	other.Secrets[0] = secret{Value: llmKey, Provider: egressapi.ProviderLLM,
		LLM: &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m-b"}}}.seal(claude, "api.anthropic.com")
	require.NoError(t, f.gw.SetTable(other))
	p := f.post(loopback, 1<<20)
	p.send(1<<20 - 100)
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) >= 1<<20 }, 5*time.Second, time.Millisecond)
	p.send(100)
	assert.Equal(t, http.StatusForbidden, p.status())
	require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) == 0 }, 5*time.Second, time.Millisecond)
	assert.Empty(t, u.sent())
}

func TestLLM_WaitsForABodyABoundedTimeAndForAnAnswerLonger(t *testing.T) {
	const wait = 300 * time.Millisecond
	f, u := llmBodies(t, func(c *gateway.Config) { c.LLMBodyTimeout = wait })
	slow := f.post(loopback, 1<<10)
	assert.Equal(t, http.StatusRequestTimeout, slow.status())
	f.waitHeld(workspaceID, 0)
	assert.Zero(t, f.gw.HeldBodies(workspaceID))
	assert.Empty(t, u.sent())

	u.answer = func(w http.ResponseWriter) { time.Sleep(3 * wait); jsonAnswer(`{}`)(w) }
	p := f.post(loopback, 1<<10)
	p.send(1 << 10)
	assert.Equal(t, http.StatusOK, p.status(), "an answer that takes longer comes")
}

func TestSetTable_PutsInNoLLMKeyItTookAwayOrChangedWhileTheBodyCame(t *testing.T) {
	gone, changed := table("api.anthropic.com"), llmTable(egressapi.LLMAnthropic)
	changed.Secrets[0] = secret{Value: marker + "new", Provider: egressapi.ProviderLLM, LLM: changed.Secrets[0].LLM}.seal(claude, "api.anthropic.com")
	for name, next := range map[string]egressapi.Table{"gone": gone, "changed": changed, "": llmTable(egressapi.LLMAnthropic)} {
		f, u := llmBodies(t)
		p := f.post(loopback, 1<<10)
		require.Eventually(t, func() bool { return f.gw.HeldBodies(workspaceID) > 0 }, 5*time.Second, time.Millisecond)
		require.NoError(t, f.gw.SetTable(next))
		p.send(1 << 10)
		if name == "" {
			assert.Equal(t, http.StatusOK, p.status(), "control: the same table")
			continue
		}
		assert.Equal(t, http.StatusForbidden, p.status(), name)
		assert.Empty(t, u.sent(), name)
	}
}

func TestLimited_IsOneLineForEachWorkspaceAndTime(t *testing.T) {
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.MaxConnections, c.LimitedEvery = 1, 500*time.Millisecond })
	require.NoError(t, f.gw.SetTable(with(table(), egressapi.Workspace{ID: wsB, Source: second})))
	for _, from := range []netip.Addr{loopback, second} {
		dialFrom(t, from, f.gatewayAddr())
	}
	f.waitHeld(workspaceID, 1)
	f.waitHeld(wsB, 1)
	total := func() (lines int, counted float64) {
		for _, l := range f.limitedLines() {
			n, _ := l["count"].(float64)
			counted += n
		}
		return len(f.limitedLines()), counted
	}
	for range 10 {
		for _, from := range []netip.Addr{loopback, second} {
			require.True(t, ended(t, dialFrom(t, from, f.gatewayAddr())))
		}
	}
	require.Eventually(t, func() bool { _, n := total(); return n == 20 }, 5*time.Second, 10*time.Millisecond)
	lines, _ := total()
	assert.Less(t, lines, 10)
	require.True(t, ended(t, dialFrom(t, loopback, f.gatewayAddr())))
	require.NoError(t, f.gw.Close())
	_, counted := total()
	assert.EqualValues(t, 21, counted, "Close writes what waits")
}
