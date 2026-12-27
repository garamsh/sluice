package gateway_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/metrics"
)

// second is the source of the tests' other workspace, wsB.
var second = netip.MustParseAddr("127.0.0.2")

// with returns t with ws beside its own workspaces.
func with(t egressapi.Table, ws ...egressapi.Workspace) egressapi.Table {
	t.Workspaces = append(t.Workspaces[:len(t.Workspaces):len(t.Workspaces)], ws...)
	return t
}

// dialFrom connects to addr from the address from.
func dialFrom(t *testing.T, from netip.Addr, addr string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: from.AsSlice()}}).Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	return c
}

// ended reports whether c's other side has ended it, and fails when it has not in c's deadline.
func ended(t *testing.T, c io.Reader) bool {
	t.Helper()
	n, err := io.Copy(io.Discard, c)
	var ne net.Error
	if ok := assert.False(t, asTimeout(err, &ne), "the connection is still open"); !ok {
		return false
	}
	return n == 0
}

func asTimeout(err error, ne *net.Error) bool {
	e, ok := err.(net.Error) //nolint:errorlint // a deadline's error is not wrapped by io.Copy
	*ne = e
	return ok && e.Timeout()
}

// echoes reports whether what c sends comes back to r.
func echoes(c net.Conn, r *bufio.Reader, line string) bool {
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		return false
	}
	got, err := r.ReadString('\n')
	return err == nil && got == line+"\n"
}

// resolvesTo has name resolve to addrs from now on.
func (f *fixture) resolvesTo(name string, addrs ...netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names[name] = addrs
}

// tooMany is the reason of a connection or a query above what its workspace may hold.
const tooMany = "the workspace holds as many connections and queries as it may"

// limitedLines returns the log's lines of what was above a limit.
func (f *fixture) limitedLines() []map[string]any {
	var out []map[string]any
	for _, l := range f.log.lines(f.t) {
		if l["outcome"] == "limited" {
			out = append(out, l)
		}
	}
	return out
}

func (f *fixture) held(id string) int { n, _ := f.gw.Held(id); return n }

func (f *fixture) waitHeld(id string, want int) {
	f.t.Helper()
	require.Eventually(f.t, func() bool { return f.held(id) == want }, 5*time.Second, 5*time.Millisecond,
		"the gateway holds %d connections of %s, not %d", f.held(id), id, want)
}

func TestHeld_AWorkspaceAtItsLimitLosesItsNextConnectionAtEveryListenerAndNoOtherWorkspaceDoes(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("sluice")
	o := newOnline(t, true, func(c *gateway.Config) { c.MaxConnections, c.Metrics = 6, metrics.New(meter) })
	o.names["web.example.org"] = []netip.Addr{publicAddr}
	require.NoError(t, o.gw.SetTable(with(onlineTable(), egressapi.Workspace{ID: wsB, Source: second, Hosts: []string{"web.example.org"}})))
	listeners := map[string]string{"proxy": o.gatewayAddr(), "http": o.addr(httpPort), "tls": o.addr(tlsPort), "dns": o.addr(dnsPort),
		"llm": o.llmListeners[0].Addr().String()}
	var first net.Conn
	for _, addr := range listeners {
		first = dialFrom(t, loopback, addr)
	}
	o.to(publicAddr, 5432)
	tcp := dialFrom(t, loopback, o.addr(tcpPort))
	listeners["tcp"] = o.addr(tcpPort)
	o.waitHeld(workspaceID, 6)

	for via, addr := range listeners {
		assert.True(t, ended(t, dialFrom(t, loopback, addr)), "one more at %s is closed unanswered", via)
	}
	assert.Empty(t, o.limitedLines(), "a line is written once its time is over")
	o.gw.LogLimited()
	lines := o.limitedLines()
	require.Len(t, lines, 1, "one line holds them all")
	assert.Equal(t, workspaceID, lines[0]["workspace"])
	assert.EqualValues(t, len(listeners), lines[0]["count"])
	assert.Equal(t, map[string]any{tooMany: float64(len(listeners))}, lines[0]["reasons"])
	for via := range listeners {
		assert.EqualValues(t, 1, counts(t, reader)["sluice.connections"]["outcome=limited,via="+via+",workspace="+workspaceID], "each is counted: %s", via)
	}

	c := dialFrom(t, second, o.gatewayAddr())
	_, err := io.WriteString(c, connectTo("web.example.org:443"))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "another workspace connects")

	_, err = io.WriteString(tcp, get("x"))
	require.NoError(t, err)
	resp, err = http.ReadResponse(bufio.NewReader(tcp), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the connections it holds go on")
	require.NoError(t, first.Close())
	o.waitHeld(workspaceID, 5)
	assert.True(t, o.answered(o.gatewayAddr(), connectTo("web.example.org:443"), get("x")), "and one that closed leaves its place")
}

// Of 60 descriptors half are kept back, and a connection may take 3: 10 connections, 5 of a workspace.
func TestHeld_EveryWorkspaceTogetherLeavesTheGatewayFilesOfItsOwn(t *testing.T) {
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Files = 60 })
	const wsC = "cccccccccccccccc"
	third := netip.MustParseAddr("127.0.0.3")
	require.NoError(t, f.gw.SetTable(with(table(), egressapi.Workspace{ID: wsB, Source: second}, egressapi.Workspace{ID: wsC, Source: third})))
	var last net.Conn
	for id, from := range map[string]netip.Addr{workspaceID: loopback, wsB: second} {
		for range 5 {
			last = dialFrom(t, from, f.gatewayAddr())
		}
		f.waitHeld(id, 5)
		assert.True(t, ended(t, dialFrom(t, from, f.gatewayAddr())), "a workspace holds no more than half")
	}
	assert.True(t, ended(t, dialFrom(t, third, f.gatewayAddr())))
	f.gw.LogLimited()
	said := map[string]any{}
	for _, l := range f.limitedLines() {
		id, _ := l["workspace"].(string)
		said[id] = l["reasons"]
	}
	assert.Equal(t, map[string]any{
		workspaceID: map[string]any{tooMany: 1.0},
		wsB:         map[string]any{tooMany: 1.0},
		wsC:         map[string]any{"the gateway holds as many connections as its file limit allows": 1.0},
	}, said)
	require.NoError(t, last.Close())
	require.Eventually(t, func() bool { return f.held(workspaceID)+f.held(wsB) == 9 }, 5*time.Second, 5*time.Millisecond)
	dialFrom(t, third, f.gatewayAddr())
	f.waitHeld(wsC, 1) // in the place of the one that closed
}

// gatewayDir is set in the process TestControlAPI_... runs itself as: the directory of its sockets.
const gatewayDir = "SLUICE_TEST_GATEWAY_DIR"

// The gateway runs in a process of its own with 256 file descriptors, and nine workspaces open more
// connections than those can hold, to a destination that keeps them open.
func TestControlAPI_AnswersWhileTheWorkspacesOpenAllTheConnectionsTheyCan(t *testing.T) {
	ids := make([]egressapi.Workspace, 9)
	for i := range ids {
		ids[i] = egressapi.Workspace{ID: strings.Repeat(string(rune('a'+i)), 16), Source: netip.AddrFrom4([4]byte{127, 0, 0, byte(i + 1)}), Hosts: []string{"api.example.com"}}
	}
	all := table()
	all.Workspaces = ids
	if dir := os.Getenv(gatewayDir); dir != "" {
		require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: 256, Max: 256}))
		f := newFixture(t)
		f.names["api.example.com"], f.target = []netip.Addr{publicAddr}, os.Getenv(gatewayDir+"_TARGET")
		require.NoError(t, f.gw.SetTable(all))
		l, err := gateway.ListenUnix(filepath.Join(dir, "control"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "proxy"), []byte(f.gatewayAddr()), 0o600))
		go func() { _ = http.Serve(l, f.gw.ControlHandler()) }() //nolint:gosec // the test's own socket
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	up, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })
	go echo(up)
	dir := socketDir(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), gatewayDir+"="+dir, gatewayDir+"_TARGET="+up.Addr().String())
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
	var proxy string
	control := &http.Client{Timeout: 5 * time.Second, Transport: unixTransport(filepath.Join(dir, "control"))}
	control.Transport.(*http.Transport).DisableKeepAlives = true
	require.Eventually(t, func() bool {
		b, err := os.ReadFile(filepath.Join(dir, "proxy"))
		proxy = string(b)
		return err == nil && proxy != ""
	}, 10*time.Second, 10*time.Millisecond, "%s", &out)

	opened, refused := 0, 0
	for i := range 40 * len(ids) {
		c := dialFrom(t, ids[i%len(ids)].Source, proxy)
		_, _ = io.WriteString(c, connectTo("api.example.com:443"))
		require.NoError(t, c.SetDeadline(time.Now().Add(2*time.Second)))
		if resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect}); err == nil && resp.StatusCode == http.StatusOK {
			opened++
		} else {
			refused++
		}
		if refused == 20 {
			break
		}
	}
	assert.Positive(t, opened, "control: the workspaces' connections are carried")
	assert.Positive(t, refused, "control: the workspaces opened all they can")

	resp, err := control.Get("http://gateway" + egressapi.HealthPath)
	require.NoError(t, err, "the control API answers")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
	none := table()
	none.Workspaces = nil
	b, err := json.Marshal(none)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPut, "http://gateway"+egressapi.TablePath, strings.NewReader(string(b)))
	require.NoError(t, err)
	resp, err = control.Do(req)
	require.NoError(t, err, "and takes a table")
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	_ = resp.Body.Close()
}

func TestHeld_AWorkspacesDNSQueriesUnderWayAreBounded(t *testing.T) {
	const most = 128
	release := make(chan struct{})
	d := newDNS(t, func(c *gateway.Config) {
		c.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if strings.HasPrefix(host, "slow") {
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return []netip.Addr{publicAddr}, nil
		}
	})
	require.NoError(t, d.gw.SetTable(with(table("*.example.net"), egressapi.Workspace{ID: wsB, Source: second, Hosts: []string{"*.example.net"}})))
	c, err := net.Dial("udp", d.udpAddr())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	queries := func() int { _, n := d.gw.Held(workspaceID); return n }
	for i := range most {
		b, err := new(dns.Msg).SetQuestion(fmt.Sprintf("slow%d.example.net.", i), dns.TypeA).Pack()
		require.NoError(t, err)
		_, err = c.Write(b)
		require.NoError(t, err)
		require.Eventually(t, func() bool { return queries() == i+1 }, 5*time.Second, time.Millisecond)
	}

	r := d.ask("udp", "one.example.net", dns.TypeA)
	assert.Equal(t, dns.RcodeServerFailure, r.Rcode, "one more is not resolved")
	d.gw.LogLimited()
	assert.Len(t, d.limitedLines(), 1)
	other := &dns.Client{Net: "udp", Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: second.AsSlice()}}}
	r, _, err = other.Exchange(new(dns.Msg).SetQuestion("one.example.net.", dns.TypeA), d.udpAddr())
	require.NoError(t, err)
	assert.Len(t, r.Answer, 1, "another workspace's is")

	close(release)
	require.Eventually(t, func() bool { return queries() == 0 }, 5*time.Second, time.Millisecond)
	assert.Len(t, d.ask("udp", "one.example.net", dns.TypeA).Answer, 1, "the ones that ended leave their places")
}

// A tunnel that carries a byte one way alone, as a model's stream does, is not a quiet one.
func TestHeld_EndsOnlyAConnectionThatCarriesNothing(t *testing.T) {
	const idle, beat, beats = 1500 * time.Millisecond, 250 * time.Millisecond, 12
	streams := func(w io.Writer) bool {
		for range beats {
			time.Sleep(beat)
			if _, err := io.WriteString(w, "."); err != nil {
				return false
			}
		}
		return true
	}
	for name, tt := range map[string]struct {
		far  func(net.Conn)
		near func(net.Conn, *bufio.Reader) bool
		want bool
	}{
		"neither side sends, nor heeds the other's end": {func(net.Conn) { <-t.Context().Done() },
			func(_ net.Conn, r *bufio.Reader) bool { _, err := r.ReadByte(); return err == nil }, false},
		"the destination alone sends": {func(c net.Conn) { streams(c) },
			func(_ net.Conn, r *bufio.Reader) bool { n, _ := io.Copy(io.Discard, r); return n == beats }, true},
		"the workspace alone sends": {func(c net.Conn) { _, _ = io.ReadFull(c, make([]byte, beats)); _, _ = io.WriteString(c, "!") },
			func(c net.Conn, r *bufio.Reader) bool { streams(c); _, err := r.ReadByte(); return err == nil }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.IdleTimeout = idle })
			far, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer func() { _ = far.Close() }()
			go func() {
				c, err := far.Accept()
				if err == nil {
					tt.far(c)
					_ = c.Close()
				}
			}()
			f.target = far.Addr().String()
			f.names["api.example.com"] = []netip.Addr{publicAddr}
			require.NoError(t, f.gw.SetTable(table("api.example.com")))
			resp, c, br := f.send(connectTo("api.example.com:443"))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, tt.want, tt.near(c, br))
			if !tt.want {
				l := f.waitLine("egress ended")
				assert.Equal(t, "the connection carried nothing for 1.5s", l["reason"])
				assert.Equal(t, "api.example.com", l["host"])
			}
			_ = c.Close()
			f.waitHeld(workspaceID, 0)
		})
	}
}

// opened is a connection a workspace holds open, and whether it still carries.
type opened func() bool

// tunnelled opens a CONNECT to host with the echo upstream behind it.
func (f *fixture) tunnelled(host string) opened {
	resp, c, br := f.send(connectTo(host))
	require.Equal(f.t, http.StatusOK, resp.StatusCode)
	require.True(f.t, echoes(c, br, "before"))
	return func() bool { return echoes(c, br, "after") }
}

// streamed asks the model API for a stream and reads its first line; the second comes when it is
// asked whether the stream still carries.
func (f *fixture) streamed() opened {
	more := make(chan struct{})
	u := &upstream{answer: func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n")
		w.(http.Flusher).Flush()
		<-more
		_, _ = io.WriteString(w, "data: 2\n")
	}}
	f.serveUpstream(newIssuer(f.t), "api.anthropic.com", u)
	require.NoError(f.t, f.gw.SetTable(llmTable(egressapi.LLMAnthropic)))
	resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
	require.Equal(f.t, http.StatusOK, resp.StatusCode)
	br := bufio.NewReader(resp.Body)
	l, err := br.ReadString('\n')
	require.NoError(f.t, err)
	require.Equal(f.t, "data: 1\n", l)
	return func() bool {
		close(more)
		l, _ := br.ReadString('\n')
		return l == "data: 2\n"
	}
}

func TestSetTable_EndsTheConnectionsTheNewTableGivesNoRightToAndNoOther(t *testing.T) {
	const host = "api.example.com"
	at := netip.PrefixFrom(publicAddr, 32)
	base := map[string]egressapi.Table{"hosts": table(host), "internet": onlineTable(), "llm": llmTable(egressapi.LLMAnthropic)}
	base["internal"] = internalTable([]string{host + ":443"}, host)
	base["internal"] = func(t egressapi.Table) egressapi.Table { t.Forbidden = append(t.Forbidden, at); return t }(base["internal"])
	open := map[string]func(o *online) opened{
		"hosts":    func(o *online) opened { return o.tunnelled(host + ":443") },
		"internal": func(o *online) opened { return o.tunnelled(host + ":443") },
		"internet": func(o *online) opened {
			o.to(publicAddr, 5432)
			c := dialFrom(o.t, loopback, o.addr(tcpPort))
			br := bufio.NewReader(c)
			require.True(o.t, echoes(c, br, "before"))
			return func() bool { return echoes(c, br, "after") }
		},
		"llm": func(o *online) opened { return o.streamed() },
	}
	changed := func(f func(t *egressapi.Table)) func(egressapi.Table) egressapi.Table {
		return func(t egressapi.Table) egressapi.Table {
			t.Workspaces = append([]egressapi.Workspace(nil), t.Workspaces...)
			f(&t)
			return t
		}
	}
	for name, tt := range map[string]struct {
		of     []string
		change func(egressapi.Table) egressapi.Table
		goesOn bool
	}{
		"the workspace is gone": {[]string{"hosts", "internal", "internet", "llm"}, changed(func(t *egressapi.Table) { t.Workspaces = nil }), false},
		"its address is another workspace's": {[]string{"hosts", "internal", "internet", "llm"},
			changed(func(t *egressapi.Table) { t.Workspaces[0].ID = wsB }), false},
		"its hosts lose the name":      {[]string{"hosts", "internal"}, changed(func(t *egressapi.Table) { t.Workspaces[0].Hosts = []string{"other.example.com"} }), false},
		"its internal loses the name":  {[]string{"internal"}, changed(func(t *egressapi.Table) { t.Workspaces[0].Internal = nil }), false},
		"it leaves the internet":       {[]string{"internet"}, changed(func(t *egressapi.Table) { t.Workspaces[0].Internet = false }), false},
		"its binding is gone":          {[]string{"llm"}, changed(func(t *egressapi.Table) { t.Workspaces[0].Bindings = nil }), false},
		"the address is forbidden":     {[]string{"hosts", "internet"}, changed(func(t *egressapi.Table) { t.Forbidden = []netip.Prefix{at} }), false},
		"the address is a workspace's": {[]string{"hosts", "internal", "internet", "llm"}, changed(func(t *egressapi.Table) { t.WorkspacePrefixes = append([]netip.Prefix{at}, workspacePrefixes...) }), false},
		"nothing changes":              {[]string{"hosts", "internal", "internet", "llm"}, changed(func(*egressapi.Table) {}), true},
		"another workspace comes":      {[]string{"hosts", "internal", "internet", "llm"}, changed(func(t *egressapi.Table) { *t = with(*t, egressapi.Workspace{ID: wsB, Source: second}) }), true},
		"it is given a host and a range is forbidden": {[]string{"hosts", "internal", "internet", "llm"}, changed(func(t *egressapi.Table) {
			t.Workspaces[0].Hosts = append([]string{"new.example.com"}, t.Workspaces[0].Hosts...)
			t.Forbidden = append([]netip.Prefix{netip.PrefixFrom(publicAddr2, 32)}, t.Forbidden...)
		}), true},
	} {
		for _, kind := range tt.of {
			t.Run(name+", "+kind, func(t *testing.T) {
				o := newOnline(t, true)
				o.target = o.upstream.Addr().String()
				o.names[host] = []netip.Addr{publicAddr}
				require.NoError(t, o.gw.SetTable(base[kind]))
				carries := open[kind](o)
				require.NoError(t, o.gw.SetTable(tt.change(base[kind])))
				assert.Equal(t, tt.goesOn, carries())
				if !tt.goesOn {
					assert.Contains(t, o.waitLine("egress ended")["reason"], "the table no longer")
				} else {
					assert.NotContains(t, o.log.String(), "egress ended")
				}
			})
		}
	}
}

// The table changes while the gateway connects for the workspace, so no connection was there to end.
func TestSetTable_RefusesAConnectionWhoseRightItTookAwayWhileItWasMade(t *testing.T) {
	var f *fixture
	f = newFixtureIn(t, t.TempDir(), func(c *gateway.Config) {
		dial := c.Dial
		c.Dial = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			up, err := dial(ctx, to)
			assert.NoError(t, f.gw.SetTable(table("other.example.com")))
			return up, err
		}
	})
	f.names["api.example.com"] = []netip.Addr{publicAddr}
	require.NoError(t, f.gw.SetTable(table("api.example.com")))
	resp, _, _ := f.send(connectTo("api.example.com:443"))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, body(t, resp), "no longer")
	assert.Len(t, f.dials(), 1, "control: the destination answered")
}

func TestSetTable_ClosesTheModelAPIsConnectionsThatWaitForARequest(t *testing.T) {
	f := newFixture(t)
	// The answer names no length, so its end comes to the workspace only once the gateway read the whole
	// of it, and by then the connection waits for the next request.
	u := &upstream{answer: func(w http.ResponseWriter) { jsonAnswer(`{}`)(w); w.(http.Flusher).Flush() }}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMAnthropic)))
	ask := func() int {
		resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
		_ = body(t, resp)
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, ask())
	f.waitHeld(workspaceID, 1)
	require.Equal(t, http.StatusOK, ask())
	require.Len(t, f.dials(), 1, "control: the second request takes the first's connection")

	require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMAnthropic)))
	require.Equal(t, http.StatusOK, ask())
	assert.Len(t, f.dials(), 1, "a table set again leaves them")
	require.NoError(t, f.gw.SetTable(with(llmTable(egressapi.LLMAnthropic), egressapi.Workspace{ID: wsB, Source: second})))
	require.Equal(t, http.StatusOK, ask())
	assert.Len(t, f.dials(), 2, "one that changed leaves none waiting")

	moved := llmTable(egressapi.LLMAnthropic)
	moved.WorkspacePrefixes = append([]netip.Prefix{netip.PrefixFrom(publicAddr, 32)}, workspacePrefixes...)
	require.NoError(t, f.gw.SetTable(moved))
	assert.Equal(t, http.StatusBadGateway, ask(), "and the next one is made to an address the table admits")
	assert.Len(t, u.sent(), 4)
}

func TestLLMClient_KeepsAWaitingConnectionForABoundedTime(t *testing.T) {
	token, ok := gateway.TokenClient(gateway.NewDialer(), nil).Transport.(*http.Transport)
	require.True(t, ok)
	for _, tr := range []*http.Transport{gateway.ModelAPITransport(gateway.LLMClient(gateway.NewDialer(), nil)), token} {
		assert.Positive(t, tr.IdleConnTimeout)
		assert.Positive(t, tr.MaxIdleConns)
	}
}

// A workspace on the internet asks for a name inside and for one there is not, and is answered the
// same by each way; the log tells them apart.
func TestInternet_TellsNoWorkspaceWhichNamesItsHostsDoNotHoldExistInside(t *testing.T) {
	const missing = "absent.example.net"
	o := newOnline(t, true)
	o.names[inside] = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
	raw := func(addr, sent string) string {
		c := dialFrom(t, loopback, addr)
		_, err := io.WriteString(c, sent)
		require.NoError(t, err)
		b, err := io.ReadAll(c)
		require.NoError(t, err)
		return string(b)
	}
	ways := map[string]func(host string) string{
		"CONNECT": func(h string) string { return raw(o.gatewayAddr(), connectTo(h+":443")) },
		"an http:// URL": func(h string) string {
			return raw(o.gatewayAddr(), "GET http://"+h+"/ HTTP/1.1\r\nHost: "+h+"\r\n\r\n")
		},
		"transparent HTTP": func(h string) string { return raw(o.addr(httpPort), get(h)) },
	}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		ways["DNS "+dns.TypeToString[qtype]] = func(h string) string {
			r := o.ask("udp", h, qtype)
			r.Id, r.Question = 0, nil
			return r.String()
		}
	}
	require.NoError(t, o.gw.SetTable(onlineTable()))
	for what, way := range ways {
		assert.Equal(t, way(missing), way(inside), what)
	}
	said := map[string]map[string]bool{inside: {}, missing: {}}
	for _, l := range o.log.lines(t) {
		if h, _ := l["host"].(string); said[h] != nil {
			said[h][fmt.Sprint(l["msg"], l["method"], l["reason"])] = true
		}
	}
	for what := range said[inside] {
		if !strings.Contains(what, "<nil>") {
			assert.False(t, said[missing][what], "the log says of both: %s", what)
			assert.Contains(t, what, "resolves only to addresses")
		}
	}
	assert.Len(t, said[inside], 4, "CONNECT, GET and DNS refused, and a DNS answer with no address")

	o.resolvesTo(inside, netip.MustParseAddr("10.1.2.3"), publicAddr)
	assert.Equal(t, dns.RcodeSuccess, o.ask("udp", inside, dns.TypeA).Rcode, "control: with a public address it exists")

	o.resolvesTo(inside, netip.MustParseAddr("10.1.2.3"))
	require.NoError(t, o.gw.SetTable(onlineTable(inside, inside+":80", missing, missing+":80")))
	for what, way := range ways {
		if !strings.HasPrefix(what, "DNS") {
			assert.NotEqual(t, way(missing), way(inside), "a name in the hosts is told why: %s", what)
		}
	}
	assert.Equal(t, dns.RcodeRefused, o.ask("udp", inside, dns.TypeA).Rcode)
	assert.Equal(t, dns.RcodeNameError, o.ask("udp", missing, dns.TypeA).Rcode)
}

// The names with public addresses of one family and internal ones of the other.
func TestInternet_AnswersNoDataForTheFamilyThatIsInside(t *testing.T) {
	o := newOnline(t, true)
	o.names["mixed.example.net"] = []netip.Addr{publicAddr, netip.MustParseAddr("fd12::1")}
	o.names["v4.example.net"] = []netip.Addr{publicAddr}
	require.NoError(t, o.gw.SetTable(onlineTable()))
	for _, name := range []string{"mixed.example.net", "v4.example.net"} {
		r := o.ask("udp", name, dns.TypeAAAA)
		assert.Equal(t, dns.RcodeSuccess, r.Rcode, name)
		assert.Empty(t, r.Answer, name)
	}
}
