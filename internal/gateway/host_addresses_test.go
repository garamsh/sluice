package gateway_test

import (
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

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
	a.fixture = newFixtureIn(t, t.TempDir(), func(c *gateway.Config) {
		c.HostAddrsTick = a.tick
		c.HostAddrs = func() ([]netip.Prefix, error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.own, a.err
		}
	})
	return a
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
