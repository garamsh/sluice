// Package metrics is the metrics' adapter (sluice ADR 0003 item 5, docs/architecture/structure.md
// §Ports): it implements the inside's port core.Metrics with OpenTelemetry instruments, the same
// counts the gateway's records and log lines hold, as metrics a collector reads.
package metrics

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/garamsh/sluice/internal/core"
)

// Metrics holds the gateway's OpenTelemetry instruments (sluice ADR 0003, mvmd ADR 0118 items 6
// and 16). An attribute is a workspace, a secret by its caller and name, a host, a model or an
// outcome; never a value, a placeholder, a header, a path or a query, as no record holds one.
type Metrics struct {
	connections metric.Int64Counter
	secretUses  metric.Int64Counter
	llmRequests metric.Int64Counter
	llmTokens   metric.Int64Counter
	llmUnread   metric.Int64Counter
	nameKnown   metric.Int64Gauge
}

var _ core.Metrics = (*Metrics)(nil)

// New makes the instruments from m, or from a meter that records nothing when m is nil.
// An instrument that cannot be made records nothing; the OpenTelemetry API returns one in its place.
func New(m metric.Meter) *Metrics {
	if m == nil {
		m = noop.NewMeterProvider().Meter("")
	}
	t := &Metrics{}
	t.connections, _ = m.Int64Counter("sluice.connections", metric.WithUnit("{connection}"),
		metric.WithDescription("Connections and requests of the workspaces, by the listener they came in on and their outcome."))
	t.secretUses, _ = m.Int64Counter("sluice.secret.uses", metric.WithUnit("{use}"),
		metric.WithDescription("Values of a secret put in a workspace's request, by destination host."))
	t.llmRequests, _ = m.Int64Counter("sluice.llm.requests", metric.WithUnit("{request}"),
		metric.WithDescription("Requests of the LLM listener that run a model with an llm secret's key, those that failed before they were sent to the model API among them."))
	t.llmTokens, _ = m.Int64Counter("sluice.llm.tokens", metric.WithUnit("{token}"),
		metric.WithDescription("Tokens a model API reported for the LLM listener's requests, by direction."))
	t.llmUnread, _ = m.Int64Counter("sluice.llm.usage.unread", metric.WithUnit("{request}"),
		metric.WithDescription("Requests of the LLM listener, sent to a model API, whose usage was not read whole."))
	t.nameKnown, _ = m.Int64Gauge("sluice.limited_name.known", metric.WithUnit("{name}"),
		metric.WithDescription("Whether the addresses of a limited name are known, 1, or not, 0, when a destination on the internet that no hosts name is refused."))
	return t
}

// Connection counts one connection or request of workspace's that came in on via with its
// outcome: carried, intercepted, forwarded, failed, refused or limited.
func (t *Metrics) Connection(workspace, via, outcome string) {
	t.connections.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("workspace", workspace), attribute.String("via", via), attribute.String("outcome", outcome)))
}

// SecretUse counts one value of u's secret put in a request to host.
func (t *Metrics) SecretUse(u core.Use, host string) {
	t.secretUses.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("workspace", u.Workspace), attribute.String("secret", u.Secret.String()), attribute.String("host", host)))
}

// LLM counts one request of u's to model and the tokens the model API reported for it.
func (t *Metrics) LLM(u core.Use, model string, in, out int64, unread bool) {
	ws, sec, mod := attribute.String("workspace", u.Workspace), attribute.String("secret", u.Secret.String()), attribute.String("model", model)
	ctx := context.Background()
	t.llmRequests.Add(ctx, 1, metric.WithAttributes(ws, sec, mod))
	t.llmTokens.Add(ctx, in, metric.WithAttributes(ws, sec, mod, attribute.String("direction", "input")))
	t.llmTokens.Add(ctx, out, metric.WithAttributes(ws, sec, mod, attribute.String("direction", "output")))
	if unread {
		t.llmUnread.Add(ctx, 1, metric.WithAttributes(ws, sec, mod))
	}
}

// LimitedName records whether the addresses of the limited name are known.
func (t *Metrics) LimitedName(name string, known bool) {
	var v int64
	if known {
		v = 1
	}
	t.nameKnown.Record(context.Background(), v, metric.WithAttributes(attribute.String("name", name)))
}
