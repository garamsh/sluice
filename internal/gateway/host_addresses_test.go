package gateway_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
)

// around is a host whose addresses change while the gateway runs.
type around struct {
	*fixture
	tick chan time.Time

	mu  sync.Mutex
	own []netip.Prefix
	err error
}

func newAround(t *testing.T, own ...string) *around {
	a := &around{tick: make(chan time.Time)}
	a.are(nil, own...)
	a.fixture = newFixtureIn(t, t.TempDir(), a.followedIn)
	return a
}

// followedIn has a gateway of c follow the host's addresses.
func (a *around) followedIn(c *gateway.Config) {
	c.HostAddrsTick = a.tick
	c.HostAddrs = func() ([]netip.Prefix, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.own, a.err
	}
}

func (a *around) are(err error, own ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.own, a.err = nil, err
	for _, p := range own {
		a.own = append(a.own, netip.MustParsePrefix(p))
	}
}

// become has the host's addresses be own, or err, and returns once the gateway took them.
func (a *around) become(err error, own ...string) {
	a.are(err, own...)
	// The gateway takes the second tick once it is through with the first.
	for range 2 {
		a.tick <- time.Time{}
	}
}

const wasHere = "93.184.215.200/32"

func TestHostAddrs_AnOpenConnectionEndsWhereItsAddressBecomesTheHosts(t *testing.T) {
	const host = "api.example.com"
	at := publicAddr.String()
	for name, tt := range map[string]struct {
		table  egressapi.Table
		become string
		goesOn bool
	}{
		"its own":                         {table(host), at + "/32", false},
		"of its network":                  {table(host), "93.184.215.1/24", false},
		"another's":                       {table(host), "93.184.214.1/24", true},
		"its own, internal":               {internalTable([]string{host + ":443"}, host), at + "/32", false},
		"of its network, internal":        {internalTable([]string{host + ":443"}, host), "93.184.215.1/24", true},
		"a network that no interface has": {table(host), "93.0.0.1/0", true},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAround(t, wasHere)
			a.resolvesTo(host, publicAddr)
			require.NoError(t, a.gw.SetTable(tt.table))
			carries := a.tunnelled(host + ":443")
			a.become(nil, tt.become)
			assert.Equal(t, tt.goesOn, carries())
		})
	}
}

func TestHostAddrs_AStreamOfAModelAPIEndsWhereItsAddressBecomesTheHosts(t *testing.T) {
	for own, goesOn := range map[string]bool{publicAddr.String() + "/32": false, "93.184.214.1/24": true} {
		a := newAround(t, wasHere)
		carries := a.streamed()
		a.become(nil, own)
		assert.Equal(t, goesOn, carries(), own)
	}
}

// What cannot be read closes the way to a new connection and ends no open one.
func TestHostAddrs_WhileTheyCannotBeReadNoConnectionIsMadeAndNoneEnds(t *testing.T) {
	const host = "api.example.com"
	a := newAround(t, wasHere)
	a.resolvesTo(host, publicAddr)
	require.NoError(t, a.gw.SetTable(table(host)))
	carries := a.tunnelled(host + ":443")
	a.become(errors.New("nobody tells"), publicAddr.String()+"/32")
	resp, _, _ := a.send(connectTo(host + ":443"))
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, "unknown", a.waitLine("egress host addresses")["outcome"])
	assert.True(t, carries())

	a.become(errors.New("nobody tells"))
	a.become(nil, wasHere)
	assert.True(t, a.tunnelled(host+":443")(), "they are read again")
	assert.Len(t, a.linesOf("egress host addresses"), 2, "a line for each change")
}

func TestHostAddrs_AreNotFollowedWithoutATick(t *testing.T) {
	const host = "api.example.com"
	a := &around{}
	a.are(nil, publicAddr.String()+"/32")
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) {
		c.HostAddrs = func() ([]netip.Prefix, error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.own, a.err
		}
	})
	f.resolvesTo(host, publicAddr)
	require.NoError(t, f.gw.SetTable(table(host)))
	resp, _, _ := f.send(connectTo(host + ":443"))
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "control: a new connection is held to them as they are now")
	a.are(nil, wasHere)
	carries := f.tunnelled(host + ":443")
	a.are(nil, publicAddr.String()+"/32")
	require.NoError(t, f.gw.SetTable(with(table(host), egressapi.Workspace{ID: wsB, Source: second})))
	assert.True(t, carries())
}

// What the file said may run out while a destination is slow to answer.
func TestHostAddrs_AConnectionMadeWhileTheyRunOutIsRefused(t *testing.T) {
	const host = "api.example.com"
	for name, runOut := range map[string]bool{"they hold": false, "they run out": true} {
		t.Run(name, func(t *testing.T) {
			a := &around{tick: make(chan time.Time)}
			a.are(nil, wasHere)
			var made net.Conn
			a.fixture = newFixtureIn(t, t.TempDir(), func(c *gateway.Config) {
				a.followedIn(c)
				dial := c.Dial
				c.Dial = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
					up, err := dial(ctx, to)
					made = up
					if runOut {
						a.are(errors.New("they ran out"))
					}
					return up, err
				}
			})
			a.resolvesTo(host, publicAddr)
			require.NoError(t, a.gw.SetTable(table(host)))
			resp, _, _ := a.send(connectTo(host + ":443"))
			if !runOut {
				assert.Equal(t, http.StatusOK, resp.StatusCode, "control")
				return
			}
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			_, err := made.Write([]byte("x"))
			assert.ErrorIs(t, err, net.ErrClosed)
		})
	}
}

func TestHostAddrs_WhileTheyCannotBeReadNoNameIsLookedUp(t *testing.T) {
	const host, other = "web.example.org", "api.example.org"
	a := &around{tick: make(chan time.Time)}
	a.are(nil, wasHere)
	o := newOnline(t, true, a.followedIn)
	o.resolvesTo(host, publicAddr)
	o.resolvesTo(other, publicAddr)
	require.NoError(t, o.gw.SetTable(onlineTable(host+":5432", other+":5432")))
	// A connection to an address that names of the hosts were answered with has them looked up again.
	for _, name := range []string{host, other} {
		require.Len(t, o.ask("udp", name, dns.TypeA).Answer, 1)
	}
	asked := func() int {
		o.fixture.mu.Lock()
		defer o.fixture.mu.Unlock()
		return len(o.resolves)
	}
	ways := o.ways()
	ways["the DNS listener"] = func(name string) bool { return len(o.ask("udp", name, dns.TypeA).Answer) > 0 }
	ways["an address that was answered for names"] = func(string) bool { return o.byAddress(publicAddr)["transparent TCP"]() }
	for what, way := range ways {
		a.are(nil, wasHere)
		before := asked()
		require.True(t, way(host), "control: %s", what)
		require.Greater(t, asked(), before, "control: %s", what)
		a.are(errors.New("nobody tells"))
		before = asked()
		assert.False(t, way(host), what)
		assert.Equal(t, before, asked(), what)
	}
}

// A connection to the model API that is kept for the next request takes none while the addresses cannot
// be read, and an answer under way goes on.
func TestHostAddrs_WhileTheyCannotBeReadNoRequestGoesOverAKeptConnection(t *testing.T) {
	a := newAround(t, wasHere)
	carries := a.streamed()
	a.become(errors.New("nobody tells"))
	assert.True(t, carries(), "the answer under way")

	u := &upstream{answer: jsonAnswer(`{}`)}
	a = newAround(t, wasHere)
	a.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	require.NoError(t, a.gw.SetTable(llmTable(egressapi.LLMAnthropic)))
	status := func() int {
		resp := a.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, status())
	require.Equal(t, http.StatusOK, status())
	require.Len(t, a.dials(), 1, "control: the connection is kept")
	a.become(errors.New("nobody tells"))
	assert.Equal(t, http.StatusBadGateway, status())
	assert.Len(t, u.sent(), 2)
	a.become(nil, wasHere)
	assert.Equal(t, http.StatusOK, status())
	assert.Len(t, a.dials(), 1, "nothing ended it")
}

func TestHostAddrs_AreRefusedInEveryFormOfAnAddress(t *testing.T) {
	const host = "api.example.com"
	a := newAround(t, "2606:2800:220:1::5/64", "93.184.215.14/24")
	require.NoError(t, a.gw.SetTable(table(host)))
	for addr, status := range map[string]int{
		"2606:2800:220:1::5":     http.StatusForbidden,
		"2606:2800:220:1::6":     http.StatusForbidden,
		"2606:2800:220:2::5":     http.StatusOK,
		"::ffff:93.184.215.14":   http.StatusForbidden,
		"::ffff:93.184.215.15":   http.StatusForbidden,
		"::ffff:93.184.216.14":   http.StatusOK,
		"64:ff9b::93.184.215.14": http.StatusForbidden,
		"64:ff9b::93.184.215.15": http.StatusForbidden,
		"64:ff9b::93.184.216.14": http.StatusOK,
	} {
		a.resolvesTo(host, netip.MustParseAddr(addr))
		resp, _, _ := a.send(connectTo(host + ":443"))
		assert.Equal(t, status, resp.StatusCode, addr)
	}
}
