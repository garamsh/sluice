package metrics_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/metrics"
)

// instrument is what a collector reads of one counter or gauge: its unit, its description and its points,
// by the attributes of the point written as key=value joined by commas in their sorted order.
type instrument struct {
	unit, description string
	points            map[string]int64
}

func collect(t *testing.T, r sdkmetric.Reader) map[string]instrument {
	var rm metricdata.ResourceMetrics
	require.NoError(t, r.Collect(context.Background(), &rm))
	out := map[string]instrument{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			var points []metricdata.DataPoint[int64]
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				points = d.DataPoints
			case metricdata.Gauge[int64]:
				points = d.DataPoints
			default:
				require.Fail(t, "not a sum or a gauge of int64", m.Name)
			}
			in := instrument{unit: m.Unit, description: m.Description, points: map[string]int64{}}
			for _, p := range points {
				var kvs []string
				for _, kv := range p.Attributes.ToSlice() {
					kvs = append(kvs, string(kv.Key)+"="+kv.Value.Emit())
				}
				in.points[strings.Join(kvs, ",")] += p.Value
			}
			out[m.Name] = in
		}
	}
	return out
}

func TestMetrics_CountEachCrossingOfThePortUnderTheNamesUnitsAndAttributesOfADR0003(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	m := metrics.New(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("sluice"))
	u := core.Use{Workspace: "ws-1", Secret: core.SecretRef{Caller: "alice", Name: "claude"}}

	m.Connection("ws-1", "proxy", "forwarded")
	m.Connection("ws-1", "dns", "refused")
	m.SecretUse(u, "api.github.com")
	m.LLM(u, "m-a", 10, 5, true)
	m.LimitedName("www.example.com", false)
	m.LimitedName("www.example.com", true)
	m.LimitedName("www.example.net", false)

	at := "model=m-a,secret=alice/claude,workspace=ws-1"
	assert.Equal(t, map[string]instrument{
		"sluice.connections": {"{connection}", "Connections and requests of the workspaces, by the listener they came in on and their outcome.",
			map[string]int64{"outcome=forwarded,via=proxy,workspace=ws-1": 1, "outcome=refused,via=dns,workspace=ws-1": 1}},
		"sluice.secret.uses": {"{use}", "Values of a secret put in a workspace's request, by destination host.",
			map[string]int64{"host=api.github.com,secret=alice/claude,workspace=ws-1": 1}},
		"sluice.llm.requests": {"{request}", "Requests of the LLM listener that run a model with an llm secret's key, those that failed before they were sent to the model API among them.",
			map[string]int64{at: 1}},
		"sluice.llm.tokens": {"{token}", "Tokens a model API reported for the LLM listener's requests, by direction.",
			map[string]int64{"direction=input," + at: 10, "direction=output," + at: 5}},
		"sluice.llm.usage.unread": {"{request}", "Requests of the LLM listener, sent to a model API, whose usage was not read whole.",
			map[string]int64{at: 1}},
		"sluice.limited_name.known": {"{name}", "Whether the addresses of a limited name are known, 1, or not, 0, when a destination on the internet that no hosts name is refused.",
			map[string]int64{"name=www.example.com": 1, "name=www.example.net": 0}},
	}, collect(t, reader))
}

func TestMetrics_MadeFromNoMeterCountWithOneThatRecordsNothing(t *testing.T) {
	m := metrics.New(nil)
	u := core.Use{Workspace: "ws-1", Secret: core.SecretRef{Caller: "alice", Name: "claude"}}
	assert.NotPanics(t, func() {
		m.Connection("ws-1", "proxy", "carried")
		m.SecretUse(u, "api.github.com")
		m.LLM(u, "m-a", 1, 1, true)
		m.LimitedName("www.example.com", true)
	})
}
