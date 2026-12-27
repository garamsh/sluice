package gateway_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// The tests of a realtime session: a brain that holds its model API's key speaks a WebSocket to it
// inside a tunnel, both ways at once, for as long as its workspace may reach the API
// (garamsh/sluice#52).

const (
	realtimeHost = "realtime.example.com"
	realtimeKey  = marker + "the-key-the-brain-holds"
	// frames is how many messages each side sends, and frameSize the size of one: 20 ms of 24 kHz
	// PCM16 audio in base64, with the event around it.
	frames    = 200
	frameSize = 1400
)

func frame(from string, i int) []byte {
	b := make([]byte, frameSize)
	copy(b, fmt.Sprintf("%s %d ", from, i))
	return b
}

// realtime is a model API over TLS that serve speaks a session of.
func realtime(t *testing.T, f *fixture, is issuer, serve func(ctx context.Context, c *websocket.Conn)) {
	f.serveTLSWith(is, realtimeHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realtimeKey {
			http.Error(w, "no key", http.StatusUnauthorized)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if !assert.NoError(t, err) {
			return
		}
		defer func() { _ = c.CloseNow() }()
		serve(r.Context(), c)
	}))
}

// echoSession sends each message it reads back.
func echoSession(ctx context.Context, c *websocket.Conn) {
	for {
		kind, b, err := c.Read(ctx)
		if err != nil || c.Write(ctx, kind, b) != nil {
			return
		}
	}
}

// session opens a session through tr, which trusts the issuer alone.
func session(t *testing.T, tr *http.Transport, is issuer) *websocket.Conn {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(is.cert)
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "wss://"+realtimeHost+"/v1/realtime", &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr}, HTTPHeader: http.Header{"Authorization": {"Bearer " + realtimeKey}}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

// onSocket is a transport whose proxy is the workspace's socket at path.
func onSocket(path string) *http.Transport {
	tr := unixTransport(path)
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"})
	return tr
}

// comesBack reports whether a message sent on c comes back.
func comesBack(t *testing.T, c *websocket.Conn) bool {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, []byte("ping")); err != nil {
		return false
	}
	_, b, err := c.Read(ctx)
	require.NotErrorIs(t, err, context.DeadlineExceeded, "the session is open and carries nothing")
	return err == nil && string(b) == "ping"
}

func TestRealtime_ASessionRunsBothWaysAtOnceThroughTheTunnel(t *testing.T) {
	f := newFixture(t)
	is := newIssuer(t)
	f.names[realtimeHost] = []netip.Addr{publicAddr}
	// exchange sends one side's messages while it reads the other's, in their order.
	exchange := func(ctx context.Context, c *websocket.Conn, me, other string) error {
		sent := make(chan error, 1)
		go func() {
			for i := range frames {
				if err := c.Write(ctx, websocket.MessageBinary, frame(me, i)); err != nil {
					sent <- err
					return
				}
			}
			sent <- nil
		}()
		for i := range frames {
			_, b, err := c.Read(ctx)
			if err != nil {
				return fmt.Errorf("message %d: %w", i, err)
			}
			if string(b) != string(frame(other, i)) {
				return fmt.Errorf("message %d is %q", i, b[:32])
			}
		}
		return <-sent
	}
	model := make(chan error, 1)
	realtime(t, f, is, func(ctx context.Context, c *websocket.Conn) {
		model <- exchange(ctx, c, "model", "brain")
		_, _, _ = c.Read(ctx) // until the brain leaves
	})
	brain := socketWorkspace(socketDir(t), wsA, realtimeHost)
	require.NoError(t, f.gw.SetTable(socketTable(brain)))

	c := session(t, onSocket(brain.Socket), is)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	require.NoError(t, exchange(ctx, c, "brain", "model"))
	require.NoError(t, <-model)
	require.NoError(t, c.CloseNow())
	line := f.waitLine("egress tunnel")
	assert.Equal(t, realtimeHost, line["host"])
	assert.Greater(t, line["bytesSent"], float64(frames*frameSize))
	assert.NotContains(t, f.log.String(), realtimeKey)
}

// Each side sends one small message and then nothing, so one the gateway held back for more would never
// come.
func TestRealtime_EachMessageIsCarriedWithoutWaitingForAnother(t *testing.T) {
	f := newFixture(t)
	is := newIssuer(t)
	f.names[realtimeHost] = []netip.Addr{publicAddr}
	realtime(t, f, is, echoSession)
	brain := socketWorkspace(socketDir(t), wsA, realtimeHost)
	require.NoError(t, f.gw.SetTable(socketTable(brain)))
	c := session(t, onSocket(brain.Socket), is)
	for range frames {
		require.True(t, comesBack(t, c))
	}
}

func TestRealtime_AWithdrawnRightEndsTheOpenSession(t *testing.T) {
	brain := func(dir string, hosts ...string) egressapi.Table {
		return socketTable(socketWorkspace(dir, wsA, hosts...), socketWorkspace(dir, wsB, realtimeHost))
	}
	for name, withdraw := range map[string]func(dir string) egressapi.Table{
		"the host":               func(dir string) egressapi.Table { return brain(dir, "other.example.com") },
		"the host's port":        func(dir string) egressapi.Table { return brain(dir, realtimeHost+":8443") },
		"the address, forbidden": func(dir string) egressapi.Table { return forbidding(brain(dir, realtimeHost), publicAddr) },
		"the workspace":          func(dir string) egressapi.Table { return socketTable(socketWorkspace(dir, wsB, realtimeHost)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			is := newIssuer(t)
			f.names[realtimeHost] = []netip.Addr{publicAddr}
			left := make(chan struct{}, 2)
			realtime(t, f, is, func(ctx context.Context, c *websocket.Conn) {
				echoSession(ctx, c)
				left <- struct{}{}
			})
			dir := socketDir(t)
			require.NoError(t, f.gw.SetTable(brain(dir, realtimeHost)))
			of := func(id string) *websocket.Conn { return session(t, onSocket(socketWorkspace(dir, id).Socket), is) }
			mine, others := of(wsA), of(wsB)
			require.True(t, comesBack(t, mine))
			require.True(t, comesBack(t, others))
			require.NoError(t, f.gw.SetTable(brain(dir, realtimeHost, "other.example.com")))
			require.True(t, comesBack(t, mine), "control: a table that leaves the right leaves the session")

			require.NoError(t, f.gw.SetTable(withdraw(dir)))
			assert.False(t, comesBack(t, mine))
			select {
			case <-left:
			case <-time.After(10 * time.Second):
				t.Error("the model API's side is open still")
			}
			if name != "the address, forbidden" {
				assert.True(t, comesBack(t, others), "another workspace's goes on")
			}
		})
	}
}

// forbidding is t with a among the caller's forbidden ranges.
func forbidding(t egressapi.Table, a netip.Addr) egressapi.Table {
	t.Forbidden = append(t.Forbidden[:len(t.Forbidden):len(t.Forbidden)], netip.PrefixFrom(a, a.BitLen()))
	return t
}

// The same session from a program that knows no proxy, at the listeners the firewall sends it to.
func TestRealtime_ASessionWithNoProxyRunsAndEndsAsOneThroughTheProxy(t *testing.T) {
	for name, tt := range map[string]struct {
		at, port uint16
	}{"port 443, by its server name": {tlsPort, 443}, "another port, by the name it was answered": {tcpPort, 8443}} {
		t.Run(name, func(t *testing.T) {
			o := newOnline(t, true)
			is := newIssuer(t)
			o.resolvesTo(realtimeHost, publicAddr)
			realtime(t, o.fixture, is, echoSession)
			host := fmt.Sprintf("%s:%d", realtimeHost, tt.port)
			require.NoError(t, o.gw.SetTable(table(host)))
			require.Len(t, o.ask("udp", realtimeHost, dns.TypeA).Answer, 1)
			o.to(publicAddr, tt.port)
			c := session(t, &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", o.addr(tt.at))
			}}, is)
			require.True(t, comesBack(t, c))
			require.NoError(t, o.gw.SetTable(table("other.example.com")))
			assert.False(t, comesBack(t, c))
		})
	}
}
