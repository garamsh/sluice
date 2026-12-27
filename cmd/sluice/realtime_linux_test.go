package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// realtimePath is where the server outside sends each message of a WebSocket back.
const realtimePath = "/v1/realtime"

func beRealtime(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	for {
		kind, b, err := c.Read(r.Context())
		if err != nil || c.Write(r.Context(), kind, b) != nil {
			return
		}
	}
}

// The delay sluice adds to a message is what its way there and back takes through sluice, less what it
// takes without. The two sessions take turns, so what else the machine does falls on both. The test
// logs the delay and asserts none, since a busy machine has no bound.
func TestProduct_ARealtimeSessionRunsThroughSluiceAndTheDelayItAddsIsLogged(t *testing.T) {
	if !inNamespaces(t) {
		return
	}
	dir, p := outsideOf(t)
	c, log := p.command("v1", "--replace")
	c.Env = append(c.Env, "GODEBUG=netdns=go")
	p.run(c, log, "v1")
	brain := p.box("brain", modelHost)
	require.NoError(t, p.client.SetTable(t.Context(), egressapi.Table{Instance: p.instance, Workspaces: []egressapi.Workspace{brain}}))

	pem, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	session := func(tr *http.Transport) *websocket.Conn {
		tr.TLSClientConfig = &tls.Config{RootCAs: roots}
		c, _, err := websocket.Dial(t.Context(), "wss://"+modelHost+realtimePath, &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.CloseNow() })
		return c
	}
	to := func(network, addr string) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	direct := session(&http.Transport{DialContext: to("tcp", outsideAddr+":443")})
	through := session(&http.Transport{DialContext: to("unix", brain.Socket), Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"})})

	// 20 ms of 24 kHz PCM16 audio in base64, with the event around it.
	message := make([]byte, 1400)
	trip := func(c *websocket.Conn) time.Duration {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		start := time.Now()
		require.NoError(t, c.Write(ctx, websocket.MessageBinary, message))
		_, b, err := c.Read(ctx)
		require.NoError(t, err)
		require.Len(t, b, len(message))
		return time.Since(start)
	}
	for _, m := range []struct {
		what  string
		n     int
		every time.Duration
	}{{"one message after the other", 1000, 0}, {"a message every 20 ms", 200, 20 * time.Millisecond}} {
		var without, with []time.Duration
		for i := range m.n {
			next := time.Now().Add(m.every)
			// The first of the two finds the machine asleep, so each is the first as often.
			if i%2 == 0 {
				without = append(without, trip(direct))
			}
			with = append(with, trip(through))
			if i%2 != 0 {
				without = append(without, trip(direct))
			}
			time.Sleep(time.Until(next))
		}
		slices.Sort(without)
		slices.Sort(with)
		for _, q := range []int{50, 95, 99} {
			a, b := without[m.n*q/100], with[m.n*q/100]
			t.Logf("%s, %d of %d bytes, percentile %d: there and back %v without sluice, %v through it, so %v added each way", m.what, m.n, len(message), q, a, b, (b-a)/2)
		}
	}
}
