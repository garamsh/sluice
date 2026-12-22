package gateway_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/metrics"
)

// counts reads r and returns each counter's points, by the counter's name and the attributes of
// the point, written as key=value joined by commas in their sorted order.
func counts(t *testing.T, r sdkmetric.Reader) map[string]map[string]int64 {
	var rm metricdata.ResourceMetrics
	require.NoError(t, r.Collect(context.Background(), &rm))
	out := map[string]map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				continue
			}
			out[m.Name] = map[string]int64{}
			for _, p := range sum.DataPoints {
				var kvs []string
				for _, kv := range p.Attributes.ToSlice() {
					kvs = append(kvs, string(kv.Key)+"="+kv.Value.Emit())
				}
				out[m.Name][strings.Join(kvs, ",")] += p.Value
			}
		}
	}
	return out
}

func TestGateway_CountsItsConnectionsAndSecretUsesAsOpenTelemetryMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("sluice")
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Metrics = metrics.New(meter) })
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	f.serveEchoTLS(is, "api.github.com")
	require.NoError(t, f.gw.SetTable(secretTable([]string{"api.github.com"}, secret{Value: value})))

	status, _, _ := do(t, f.proxyClient(), newRequest(t, http.MethodGet, "http://api.github.com/x", "", "Authorization", "Bearer GH_TOKEN"))
	require.Equal(t, http.StatusOK, status)
	resp, _, _ := f.send(connectTo("evil.example.com:443"))
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	f.waitLine("egress refused")

	got := counts(t, reader)
	assert.Equal(t, map[string]int64{
		"outcome=forwarded,via=proxy,workspace=" + workspaceID: 1,
		"outcome=refused,via=proxy,workspace=" + workspaceID:   1,
	}, got["sluice.connections"])
	assert.Equal(t, map[string]int64{"host=api.github.com,secret=alice/github,workspace=" + workspaceID: 1}, got["sluice.secret.uses"])
	for name, points := range got {
		for key := range points {
			assert.NotContains(t, key, marker, "%s holds a secret's value", name)
			assert.NotContains(t, key, "GH_TOKEN", "%s holds a placeholder", name)
			assert.NotContains(t, key, "/x", "%s holds a path", name)
		}
	}
}

func TestGateway_CountsATransparentListenersConnectionsByTheListener(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("sluice")
	tr := newTransparent(t, func(c *gateway.Config) { c.Metrics = metrics.New(meter) })
	tr.names["plain.example.net"] = []netip.Addr{publicAddr2}
	tr.serveEchoPlain()
	require.NoError(t, tr.gw.SetTable(table("plain.example.net:80")))
	status, _, _ := do(t, tr.client(nil), newRequest(t, http.MethodGet, "http://plain.example.net/x", ""))
	require.Equal(t, http.StatusOK, status)

	got := counts(t, reader)
	assert.Equal(t, map[string]int64{"outcome=forwarded,via=http,workspace=" + workspaceID: 1}, got["sluice.connections"])
}

// A destination may keep its connection open after its answer, though the gateway asks it to close.
func TestGateway_CountsAForwardedRequestByTheTimeItsAnswerIsRead(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("sluice")
	tr := newTransparent(t, func(c *gateway.Config) { c.Metrics = metrics.New(meter) })
	tr.names["plain.example.net"] = []netip.Addr{publicAddr2}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	read := make(chan struct{})
	t.Cleanup(func() { close(read) })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
		<-read
	}()
	tr.mu.Lock()
	tr.target = l.Addr().String()
	tr.mu.Unlock()
	require.NoError(t, tr.gw.SetTable(table("plain.example.net:80")))

	status, _, _ := do(t, tr.client(nil), newRequest(t, http.MethodGet, "http://plain.example.net/x", ""))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, map[string]int64{"outcome=forwarded,via=http,workspace=" + workspaceID: 1}, counts(t, reader)["sluice.connections"])
	assert.NotContains(t, tr.log.String(), "egress request", "the destination's connection is still open, so the relay has not ended")
}

func TestLLM_CountsRequestsTokensAndLimitsAsOpenTelemetryMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("sluice")
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.Metrics = metrics.New(meter) })
	u := &upstream{answer: jsonAnswer(`{"usage":{"input_tokens":10,"output_tokens":5}}`)}
	f.serveUpstream(newIssuer(t), "api.anthropic.com", u)
	f.setNow(time.Date(2026, 12, 13, 10, 0, 15, 0, time.UTC))
	require.NoError(t, f.gw.SetTable(llmTable(egressapi.LLMAnthropic, egressapi.LLMLimits{RequestsPerMinute: 1})))

	resp := f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
	require.Equal(t, http.StatusOK, resp.StatusCode, body(t, resp))
	resp = f.llmRequest(loopback, "claude", "X-Api-Key", llmPlaceholder, "m-a")
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	f.waitLine("egress llm") // written once the answer has ended and its tokens are counted

	got := counts(t, reader)
	at := "model=m-a,secret=alice/claude,workspace=" + workspaceID
	assert.Equal(t, map[string]int64{at: 1}, got["sluice.llm.requests"])
	assert.Equal(t, map[string]int64{"direction=input," + at: 10, "direction=output," + at: 5}, got["sluice.llm.tokens"])
	assert.Equal(t, map[string]int64{"limit=" + egressapi.LimitRequestsPerMinute + "," + at: 1}, got["sluice.llm.limits"])
}
