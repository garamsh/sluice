package gateway_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/gateway"
)

// The tests of the addresses that are set for an internal destination (sluice ADR 0028).

const (
	setAddr   = "10.9.0.5"
	otherAddr = "10.9.0.6"
	notSet    = "internal addresses that are not set for it"
)

func addrs(as ...string) []netip.Addr {
	out := make([]netip.Addr, len(as))
	for i, a := range as {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

// setTable is a table whose workspace reaches inside on the ports of checked's ways, as an internal
// destination at the addresses set; nil sets none.
func setTable(set []string) egressapi.Table {
	all := []string{inside + ":443", inside + ":8443", inside + ":80"}
	t := internalTable(all, all...)
	if set != nil {
		t.Workspaces[0].InternalAddresses = map[string][]string{}
		for _, d := range all {
			t.Workspaces[0].InternalAddresses[d] = set
		}
	}
	return t
}

// answers are what a name answers, the addresses set for it, which of its answers is connected to, none
// for "", and which are recorded as refused.
var answers = map[string]struct {
	set     []string
	answer  []string
	reached string
	refused []string
}{
	"the address that is set":                    {[]string{setAddr}, []string{setAddr}, setAddr, nil},
	"another private address":                    {[]string{setAddr}, []string{otherAddr}, "", []string{otherAddr}},
	"a private IPv6 address":                     {[]string{setAddr}, []string{"fd12::5"}, "", []string{"fd12::5"}},
	"IPv6 with another IPv4 address in it":       {[]string{setAddr}, []string{"64:ff9b::a09:6"}, "", []string{otherAddr}},
	"IPv6 with the set IPv4 address in it":       {[]string{setAddr}, []string{"64:ff9b::a09:5"}, "64:ff9b::a09:5", nil},
	"a mapped address of the set one":            {[]string{setAddr}, []string{"::ffff:" + setAddr}, setAddr, nil},
	"the set address written inside IPv6":        {[]string{"64:ff9b::a09:5"}, []string{setAddr}, setAddr, nil},
	"an address in a set prefix":                 {[]string{"10.9.0.0/24"}, []string{otherAddr}, otherAddr, nil},
	"loopback and another private address":       {[]string{setAddr}, []string{"127.0.0.1", otherAddr}, "", []string{otherAddr}},
	"loopback and the set address":               {[]string{setAddr}, []string{"127.0.0.1", setAddr}, setAddr, nil},
	"loopback that is set":                       {[]string{"127.0.0.1"}, []string{"127.0.0.1"}, "", nil},
	"another private address and the set one":    {[]string{setAddr}, []string{otherAddr, setAddr}, setAddr, nil},
	"a public address, none set":                 {[]string{}, []string{"93.184.216.34"}, "93.184.216.34", nil},
	"a private address, none set":                {[]string{}, []string{setAddr}, "", []string{setAddr}},
	"a public and a private address, none set":   {[]string{}, []string{"93.184.216.34", setAddr}, "93.184.216.34", nil},
	"a private and a public address, none set":   {[]string{}, []string{setAddr, "93.184.216.34"}, "93.184.216.34", nil},
	"an address on the host's network":           {[]string{setAddr}, []string{"93.184.215.6"}, "", []string{"93.184.215.6"}},
	"an address in forbidden":                    {[]string{setAddr}, []string{"34.118.230.1"}, "", []string{"34.118.230.1"}},
	"control: another private address, no field": {nil, []string{otherAddr}, otherAddr, nil},
}

// refusedIn returns the addresses g recorded as refused, by the port they were refused on, and checks
// what else the records hold.
func refusedIn(t *testing.T, f *fixture, host string, secret *egressapi.SecretRef) map[uint16][]string {
	t.Helper()
	out := map[uint16][]string{}
	for _, r := range readRecords(t, f.gw, "", 0).Records {
		if a := r.RefusedAddress; a != nil {
			assert.Equal(t, workspaceID, a.Workspace)
			assert.Equal(t, host, a.Host)
			assert.Equal(t, secret, a.Secret)
			assert.WithinDuration(t, time.Now(), a.At, time.Minute)
			out[a.Port] = append(out[a.Port], a.Address.String())
		}
	}
	return out
}

func TestAddresses_AnInternalDestinationIsReachedOnlyAtOneSetForIt(t *testing.T) {
	ports := map[string]uint16{"CONNECT to 443": 443, "CONNECT to another port": 8443, "an http:// URL": 80, "transparent HTTP": 80, "transparent TLS": 443}
	for name, tt := range answers {
		t.Run(name, func(t *testing.T) {
			for by, port := range ports {
				c := newChecked(t, true, ok)
				c.names[inside] = addrs(tt.answer...)
				require.NoError(t, c.gw.SetTable(setTable(tt.set)))
				assert.Equal(t, tt.reached != "", c.ways()[by](inside), by)
				if tt.reached != "" {
					assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(tt.reached), port)}, c.dials(), by)
				} else {
					assert.Empty(t, c.dials(), by)
				}
				want := map[uint16][]string{}
				if tt.refused != nil {
					want[port] = tt.refused
					assert.Contains(t, c.waitLine("egress refused")["reason"], notSet, by)
				}
				assert.Equal(t, want, refusedIn(t, c.fixture, inside, nil), by)
				c.fixture.mu.Lock()
				assert.Len(t, c.resolves, 1, "%s: the name is resolved once", by)
				c.fixture.mu.Unlock()
			}
		})
	}
}

func TestAddresses_AModelAPIIsReachedOnlyAtOneSetForItsSecret(t *testing.T) {
	const host = "api.anthropic.com"
	for name, tt := range answers {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			u := &upstream{answer: jsonAnswer(`{}`)}
			f.serveUpstream(newIssuer(t), host, u)
			f.names[host] = addrs(tt.answer...)
			tb := llmTable(egressapi.LLMAnthropic)
			tb.Secrets[0].Addresses = tt.set
			require.NoError(t, f.gw.SetTable(tb))
			resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
			want := map[uint16][]string{}
			if tt.reached != "" {
				assert.Equal(t, http.StatusOK, resp.StatusCode)
				assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(tt.reached), 443)}, f.dials())
			} else {
				assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
				assert.Empty(t, f.dials())
			}
			if tt.refused != nil {
				want[443] = tt.refused
				assert.Contains(t, body(t, resp), notSet)
			}
			assert.Equal(t, want, refusedIn(t, f, host, &claude))
		})
	}
}

func TestAddresses_AModelAPIsRefusalIsRecordedAtTheTimeOfTheRefusal(t *testing.T) {
	const host = "api.anthropic.com"
	f := newFixture(t)
	f.names[host] = addrs(otherAddr)
	tb := llmTable(egressapi.LLMAnthropic)
	tb.Secrets[0].Addresses = []string{setAddr}
	require.NoError(t, f.gw.SetTable(tb))
	began := time.Date(2026, 12, 27, 10, 0, 30, 0, time.UTC)
	f.setNow(began)

	f.mu.Lock()
	addr := f.llmListeners[0].Addr().String()
	f.mu.Unlock()
	send, w := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/llm/claude/v1/messages", send)
	require.NoError(t, err)
	req.Header.Set("X-Api-Key", llmPlaceholder)
	// The body is sent once the gateway reads it, which is after the request began there.
	req.Header.Set("Expect", "100-continue")
	tr := &http.Transport{ExpectContinueTimeout: time.Minute}
	t.Cleanup(tr.CloseIdleConnections)
	answered := make(chan int, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		if err != nil {
			answered <- 0
			return
		}
		_ = resp.Body.Close()
		answered <- resp.StatusCode
	}()
	_, err = io.WriteString(w, `{"model":"m-a",`)
	require.NoError(t, err)
	refused := began.Add(time.Minute)
	f.setNow(refused)
	_, err = io.WriteString(w, `"messages":[]}`)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Equal(t, http.StatusBadGateway, <-answered)
	f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")

	var at []time.Time
	for _, r := range readRecords(t, f.gw, "", 0).Records {
		if r.RefusedAddress != nil {
			at = append(at, r.RefusedAddress.At)
		}
	}
	assert.Equal(t, []time.Time{refused}, at, "one record for two refusals in the minute, whenever each request began")
}

func TestAddresses_DNSAnswersOnlyTheOnesSetOnSomePort(t *testing.T) {
	for name, tt := range answers {
		t.Run(name, func(t *testing.T) {
			c := newChecked(t, true, ok)
			c.names[inside] = addrs(tt.answer...)
			require.NoError(t, c.gw.SetTable(setTable(tt.set)))
			qtype := dns.TypeAAAA
			if c.names[inside][len(tt.answer)-1].Unmap().Is4() {
				qtype = dns.TypeA
			}
			r := c.ask("udp", inside, qtype)
			want := map[uint16][]string{}
			if tt.reached != "" {
				require.Len(t, r.Answer, 1)
				assert.Contains(t, r.Answer[0].String(), tt.reached)
			} else {
				assert.Equal(t, dns.RcodeRefused, r.Rcode)
			}
			if tt.refused != nil {
				want = map[uint16][]string{443: tt.refused, 8443: tt.refused, 80: tt.refused}
				assert.Contains(t, c.waitLine("egress refused")["reason"], notSet)
			}
			assert.Equal(t, want, refusedIn(t, c.fixture, inside, nil))
		})
	}
	c := newChecked(t, true, ok)
	c.names[inside] = addrs("93.184.216.34", "fd12::5")
	require.NoError(t, c.gw.SetTable(setTable([]string{})))
	assert.Equal(t, dns.RcodeRefused, c.ask("udp", inside, dns.TypeAAAA).Rcode)
	assert.Empty(t, refusedIn(t, c.fixture, inside, nil), "the name is reached at its other address, so no connection is refused")

	c = newChecked(t, true, ok)
	c.names[inside] = addrs(otherAddr)
	tb := setTable([]string{setAddr})
	tb.Workspaces[0].InternalAddresses[inside+":8443"] = []string{otherAddr}
	require.NoError(t, c.gw.SetTable(tb))
	assert.Len(t, c.ask("udp", inside, dns.TypeA).Answer, 1, "a query names no port, so one port's address is answered")
	assert.False(t, c.ways()["CONNECT to 443"](inside), "and opens no other port")
	assert.True(t, c.ways()["CONNECT to another port"](inside))
}

// The name answers a public address, and a private one when it is asked again.
func TestAddresses_ANameThatWasPublicIsRefusedOnceItIsPrivate(t *testing.T) {
	for _, set := range [][]string{{}, nil} {
		c := newChecked(t, true, ok)
		c.resolvesTo(inside, publicAddr)
		require.NoError(t, c.gw.SetTable(setTable(set)))
		way := c.ways()["CONNECT to 443"]
		require.True(t, way(inside))
		c.resolvesTo(inside, addrs(setAddr)...)
		assert.Equal(t, set == nil, way(inside), "control: a table without the field reaches it")
	}
}

func TestAddresses_LeaveTheFakeIPRangeAsItIs(t *testing.T) {
	o := newFaked(t, fakeRange)
	tb := setTable([]string{})
	tb.Forbidden = append([]netip.Prefix{fakeRange}, tb.Forbidden...)
	require.NoError(t, o.gw.SetTable(tb))
	assert.True(t, o.ways()["CONNECT to 443"](inside))
	assert.Empty(t, refusedIn(t, o.fixture, inside, nil))
}

func TestAddresses_ATableThatTakesOneOutEndsTheConnectionsToItAndNoOther(t *testing.T) {
	for name, tt := range map[string]struct {
		at     string
		then   []string
		goesOn bool
	}{
		"taken out":                          {setAddr, []string{otherAddr}, false},
		"none set any more":                  {setAddr, []string{}, false},
		"taken out, on the host's network":   {"93.184.215.6", []string{otherAddr}, false},
		"another added":                      {setAddr, []string{setAddr, otherAddr}, true},
		"a prefix that holds it, in place":   {setAddr, []string{"10.9.0.0/24"}, true},
		"no field any more":                  {setAddr, nil, true},
		"none set any more, at a public one": {"93.184.216.34", []string{}, true},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOnline(t, true)
			o.target = o.upstream.Addr().String()
			o.names[inside] = addrs(tt.at)
			require.NoError(t, o.gw.SetTable(setTable([]string{tt.at})))
			carries := o.tunnelled(inside + ":443")
			require.NoError(t, o.gw.SetTable(setTable(tt.then)))
			assert.Equal(t, tt.goesOn, carries())
		})
	}
}

// An HTTP/2 client keeps one tunnel for all its requests.
func TestAddresses_AnHTTP2ConnectionCarriesNoRequestToAnAddressTakenOut(t *testing.T) {
	f := newFixture(t)
	var served atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		_, _ = io.WriteString(w, r.Proto)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.target = srv.Listener.Addr().String()
	f.names["example.com"] = addrs(setAddr)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots},
		Proxy: func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: f.gatewayAddr()}, nil }}}
	t.Cleanup(cl.CloseIdleConnections)
	set := func(as ...string) {
		tb := internalTable([]string{"example.com:443"}, "example.com")
		tb.Workspaces[0].InternalAddresses = map[string][]string{"example.com:443": as}
		require.NoError(t, f.gw.SetTable(tb))
	}
	get := func() string {
		resp, err := cl.Get("https://example.com/")
		if err != nil {
			return ""
		}
		defer func() { _ = resp.Body.Close() }()
		return body(t, resp)
	}
	set(setAddr)
	require.Equal(t, "HTTP/2.0", get())
	require.Equal(t, "HTTP/2.0", get())
	require.Len(t, f.dials(), 1, "control: the second request takes the first's connection")
	set(otherAddr)
	assert.Empty(t, get())
	assert.EqualValues(t, 2, served.Load())
	assert.Len(t, f.dials(), 1)
}

func TestAddresses_AModelAPIsConnectionCarriesNoRequestToAnAddressTakenOut(t *testing.T) {
	const host = "api.anthropic.com"
	table := func(as ...string) egressapi.Table {
		tb := llmTable(egressapi.LLMAnthropic)
		tb.Secrets[0].Addresses = as
		return tb
	}
	t.Run("one that waits for a request", func(t *testing.T) {
		f := newFixture(t)
		u := &upstream{answer: func(w http.ResponseWriter) { jsonAnswer(`{}`)(w); w.(http.Flusher).Flush() }}
		f.serveUpstream(newIssuer(t), host, u)
		f.names[host] = addrs(setAddr)
		require.NoError(t, f.gw.SetTable(table(setAddr)))
		ask := func() int {
			resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
			_ = body(t, resp)
			return resp.StatusCode
		}
		require.Equal(t, http.StatusOK, ask())
		f.waitHeld(workspaceID, 1)
		require.Equal(t, http.StatusOK, ask())
		require.Len(t, f.dials(), 1, "control: the second request takes the first's connection")
		require.NoError(t, f.gw.SetTable(table(otherAddr)))
		assert.Equal(t, http.StatusBadGateway, ask())
		assert.Len(t, u.sent(), 2)
		assert.Len(t, f.dials(), 1)
	})
	for name, tt := range map[string]struct {
		then   []string
		goesOn bool
	}{"one with an answer under way": {[]string{otherAddr}, false}, "control: another is added": {[]string{setAddr, otherAddr}, true}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			more := make(chan struct{})
			u := &upstream{answer: func(w http.ResponseWriter) {
				_, _ = io.WriteString(w, "1")
				w.(http.Flusher).Flush()
				<-more
				_, _ = io.WriteString(w, "2")
			}}
			f.serveUpstream(newIssuer(t), host, u)
			f.names[host] = addrs(setAddr)
			require.NoError(t, f.gw.SetTable(table(setAddr)))
			resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
			first := make([]byte, 1)
			_, err := io.ReadFull(resp.Body, first)
			require.NoError(t, err)
			require.NoError(t, f.gw.SetTable(table(tt.then...)))
			close(more)
			rest, _ := io.ReadAll(resp.Body)
			assert.Equal(t, tt.goesOn, string(rest) == "2")
		})
	}
}

// Two secrets name one host at addresses of their own: a request of the one never goes over the
// connection that waits from a request of the other.
func TestAddresses_AModelAPIsConnectionIsOneSecretsAlone(t *testing.T) {
	const host = "api.anthropic.com"
	f := newFixture(t)
	u := &upstream{answer: func(w http.ResponseWriter) { jsonAnswer(`{}`)(w); w.(http.Flusher).Flush() }}
	f.serveUpstream(newIssuer(t), host, u)
	f.names[host] = addrs(setAddr)
	tb := llmTable(egressapi.LLMAnthropic)
	tb.Secrets[0].Addresses = []string{setAddr}
	other := egressapi.SecretRef{Caller: "alice", Name: "other"}
	second := secret{Value: llmKey, Provider: egressapi.ProviderLLM, LLM: tb.Secrets[0].LLM}.seal(other, host)
	second.Addresses = []string{otherAddr}
	tb.Secrets = append(tb.Secrets, second)
	tb.Workspaces[0].Bindings = append(tb.Workspaces[0].Bindings, egressapi.Binding{Placeholder: "OTHER-placeholder", Secret: other})
	require.NoError(t, f.gw.SetTable(tb))

	resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = body(t, resp)
	f.waitHeld(workspaceID, 1)
	resp = f.llmRequest(loopback, "other", "X-Api-Key", "OTHER-placeholder", "m-a")
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
	assert.Contains(t, body(t, resp), notSet)
	assert.Len(t, u.sent(), 1)
}

// The table is set through the control API's client, whose JSON the gateway reads.
func TestControl_TakesAnEmptyListOfAddressesAsNoneSet(t *testing.T) {
	for name, set := range map[string][]string{"empty": {}, "no field": nil} {
		c := newChecked(t, true, ok)
		c.names[inside] = addrs(setAddr)
		client, _ := control(t, c.gw)
		require.NoError(t, client.SetTable(t.Context(), setTable(set)))
		assert.Equal(t, set == nil, c.ways()["CONNECT to 443"](inside), name)
	}
}

// The table changes while the gateway connects, so no connection was there to end.
func TestAddresses_AConnectionMadeWhileItsAddressIsTakenOutCarriesNothing(t *testing.T) {
	const host = "api.anthropic.com"
	for name, change := range map[string]func(*egressapi.Table){
		"control: nothing changes": func(*egressapi.Table) {},
		"the address is taken out": func(tb *egressapi.Table) { tb.Secrets[0].Addresses = []string{otherAddr} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			u := &upstream{answer: jsonAnswer(`{}`)}
			f.serveUpstream(newIssuer(t), host, u)
			f.names[host] = addrs(setAddr)
			tb := llmTable(egressapi.LLMAnthropic)
			tb.Secrets[0].Addresses = []string{setAddr}
			require.NoError(t, f.gw.SetTable(tb))
			then := llmTable(egressapi.LLMAnthropic)
			then.Secrets[0].Sealed, then.Secrets[0].Addresses = tb.Secrets[0].Sealed, []string{setAddr}
			change(&then)
			f.gw.BeforeDial(func() { assert.NoError(t, f.gw.SetTable(then)) })
			req, err := http.NewRequest(http.MethodPost, "http://"+f.llmListeners[0].Addr().String()+"/llm/claude/v1/messages", strings.NewReader(`{"model":"m-a"}`))
			require.NoError(t, err)
			req.Header.Set("X-Api-Key", llmPlaceholder)
			resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}).Do(req)
			if err == nil {
				defer func() { _ = resp.Body.Close() }()
			}
			assert.Len(t, f.dials(), 1)
			if strings.HasPrefix(name, "control") {
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, resp.StatusCode)
				assert.Len(t, u.sent(), 1)
				return
			}
			assert.Empty(t, u.sent())
			assert.True(t, err != nil || resp.StatusCode == http.StatusBadGateway)
		})
	}
}

// The workspace's own connection ends with the binding, so the gateway's to the model API is asked for
// here by its client alone.
func TestLLMClient_ConnectsForNoSecretTheTableNoLongerBinds(t *testing.T) {
	const host = "api.anthropic.com"
	unbound := llmTable(egressapi.LLMAnthropic)
	unbound.Workspaces[0].Bindings = nil
	for name, tt := range map[string]struct {
		before, during egressapi.Table
		dials          int
		refused        bool
	}{
		"control: it binds it":         {llmTable(egressapi.LLMAnthropic), llmTable(egressapi.LLMAnthropic), 1, false},
		"it does not":                  {unbound, unbound, 0, true},
		"it stops as the dial is made": {llmTable(egressapi.LLMAnthropic), unbound, 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			d := gateway.NewDialer()
			f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Dialer = d })
			f.serveUpstream(newIssuer(t), host, &upstream{answer: jsonAnswer(`{}`)})
			f.names[host] = addrs(setAddr)
			require.NoError(t, f.gw.SetTable(tt.before))
			f.gw.BeforeDial(func() { assert.NoError(t, f.gw.SetTable(tt.during)) })
			req, err := http.NewRequestWithContext(gateway.ForSecret(t.Context(), core.SecretRef{Caller: claude.Caller, Name: claude.Name}), http.MethodGet, "https://"+host+"/v1/models", nil)
			require.NoError(t, err)
			resp, err := gateway.LLMClient(d, f.roots).Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			var refused *core.AddressRefusal
			assert.Equal(t, tt.refused, errors.As(err, &refused), "%v", err)
			assert.Len(t, f.dials(), tt.dials)
		})
	}
}
