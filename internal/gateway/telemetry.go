package gateway

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/garamsh/sluice/egressapi"
)

// telemetry holds the gateway's OpenTelemetry instruments (sluice ADR 0003, mvmd ADR 0118 items 6
// and 16): the same counts its records and log lines hold, as metrics a collector reads. An
// attribute is a workspace, a secret by its caller and name, a host, a model or an outcome; never a
// value, a placeholder, a header, a path or a query, as no record holds one.
type telemetry struct {
	connections metric.Int64Counter
	secretUses  metric.Int64Counter
	llmRequests metric.Int64Counter
	llmTokens   metric.Int64Counter
	llmLimits   metric.Int64Counter
}

// newTelemetry makes the instruments from m, or from a meter that records nothing when m is nil.
// An instrument that cannot be made records nothing; the OpenTelemetry API returns one in its place.
func newTelemetry(m metric.Meter) *telemetry {
	if m == nil {
		m = noop.NewMeterProvider().Meter("")
	}
	t := &telemetry{}
	t.connections, _ = m.Int64Counter("sluice.connections", metric.WithUnit("{connection}"),
		metric.WithDescription("Connections and requests of the workspaces, by the listener they came in on and their outcome."))
	t.secretUses, _ = m.Int64Counter("sluice.secret.uses", metric.WithUnit("{use}"),
		metric.WithDescription("Values of a secret put in a workspace's request, by destination host."))
	t.llmRequests, _ = m.Int64Counter("sluice.llm.requests", metric.WithUnit("{request}"),
		metric.WithDescription("Requests the LLM listener sent to a model API with an llm secret's key."))
	t.llmTokens, _ = m.Int64Counter("sluice.llm.tokens", metric.WithUnit("{token}"),
		metric.WithDescription("Tokens a model API reported for the LLM listener's requests, by direction."))
	t.llmLimits, _ = m.Int64Counter("sluice.llm.limits", metric.WithUnit("{request}"),
		metric.WithDescription("Requests the LLM listener stopped at an llm secret's limit."))
	return t
}

// use is one workspace's use of one secret, as the metrics name it.
type use struct {
	workspace string
	secret    egressapi.SecretRef
}

// connection counts one connection or request of rec's with its outcome: carried, intercepted,
// forwarded, failed or refused.
func (t *telemetry) connection(rec record, outcome string) {
	t.connections.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("workspace", rec.workspace), attribute.String("via", rec.via), attribute.String("outcome", outcome)))
}

// secretUse counts one value of u's secret put in a request to host.
func (t *telemetry) secretUse(u use, host string) {
	t.secretUses.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("workspace", u.workspace), attribute.String("secret", u.secret.String()), attribute.String("host", host)))
}

// llm counts one request of u's to model and the tokens the model API reported for it.
func (t *telemetry) llm(u use, model string, in, out int64) {
	ws, sec, mod := attribute.String("workspace", u.workspace), attribute.String("secret", u.secret.String()), attribute.String("model", model)
	ctx := context.Background()
	t.llmRequests.Add(ctx, 1, metric.WithAttributes(ws, sec, mod))
	t.llmTokens.Add(ctx, in, metric.WithAttributes(ws, sec, mod, attribute.String("direction", "input")))
	t.llmTokens.Add(ctx, out, metric.WithAttributes(ws, sec, mod, attribute.String("direction", "output")))
}

// limit counts one request of u's to model stopped at limit.
func (t *telemetry) limit(u use, model string, limit string) {
	t.llmLimits.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("workspace", u.workspace), attribute.String("secret", u.secret.String()),
		attribute.String("model", model), attribute.String("limit", limit)))
}
