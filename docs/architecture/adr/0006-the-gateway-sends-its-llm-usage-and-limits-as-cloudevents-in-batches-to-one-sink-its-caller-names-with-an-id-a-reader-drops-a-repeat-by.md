# ADR 0006: the gateway sends its LLM usage and limits as CloudEvents in batches to one sink its caller names, with an id a reader drops a repeat by

> Status: accepted
> Date: 2026-12-18

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[mvmd ADR 0118](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0118-a-workspace-is-an-agent-sandbox-sandbox-on-an-mvmd-runtimeclass-on-a-desktop-and-on-a-cluster-and-our-sleep-depths-node-wake-and-template-restore-go-under-it-through-its-extension-points-from-the-first-version.md) item 6 decided that usage, limits reached and requests stopped at a limit are CloudEvents the gateway sends to the sink the operator configures, each with an id a reader deduplicates on. garamsh/sluice#3 asks for them with `cloudevents/sdk-go`. Until now the gateway held its records only for its host to read (`GET /v1/records`, [ADR 0003](0003-the-gateway-takes-a-workspaces-ports-80-and-443-at-transparent-listeners-by-host-and-server-name-and-counts-what-it-records-as-opentelemetry-metrics.md)) and logged them. garam's connector in a cluster is the reader garam has (garam bot ADR 0096 decision 4, garamsh/garam#3103): it takes the events in the cluster and reports them to garam, and needs a type and an id it can rely on.

## Decision

1. **One sink, named by the caller.** `--events-sink` is an `http` or `https` URL; with none the gateway sends no event. `--events-token-file` names a file whose content is sent as `Authorization: Bearer` and is read again before each post, so a projected ServiceAccount token rotated by the kubelet needs no restart. `--events-source` is the events' `source`, `/sluice/<host name>` by default. The gateway knows nothing of who reads the sink, as it knows nothing of its callers (ADR 0001).
2. **The events are the LLM records, one each.** Each `LLMUsage` (a workspace's use of one LLM secret for one model in one minute) and each `LLMLimit` (a request refused at a limit) is an event, of type `sh.garam.sluice.llm.usage` or `sh.garam.sluice.llm.limit`. Its `data`, `application/json`, is the record as `GET /v1/records` answers it; its `subject` is the record's workspace; its `time` the usage's minute or the limit's `At`. A `SecretUse` and a `SealFailure` are not sent: they are the host's, and the first version's reader reads model usage alone. The type names and the format are in `egressapi/events.go`, so a reader takes them from the release it reads.
3. **The id is the record's epoch and sequence, `<epoch>-<seq>`.** The epoch is random at each start, so the pair is unique for a source across restarts, and a reader that keeps the source and id of the events it took drops an event sent again.
4. **Batches of the CloudEvents JSON batch format.** A post carries up to 100 events, `Content-Type: application/cloudevents-batch+json`, oldest first. `cloudevents/sdk-go`'s `event` builds and checks each one; the gateway posts the batch itself, since the SDK's HTTP client sends one event a request.
5. **At least once, bounded.** The gateway holds the events not yet taken in an outbox of their own, at most 10000, dropping the oldest past that and logging how many. A batch is forgotten once the sink answers 2xx, and posted again after any other answer or none, after a second doubling to a minute; a batch the sink answers 4xx other than 408 and 429 is dropped and logged, since sending it again cannot help. The outbox is apart from the records, so a host that forgets records it read loses no event, and a restart loses what the outbox held.

## Consequences

- A release's binary links `cloudevents/sdk-go/v2/event` and the JSON encoders it uses (json-iterator, modern-go), which `packaging/NOTICE` names with their licences.
- A reader that drops repeats by source and id counts each minute's usage once, whatever the retries.
- The DNS listener and the OpenTelemetry part of #3 are apart from this; #3 stays open for the DNS listener.

## Signs the decision was wrong

- Sinks that cannot take the batch format, so a caller asks for one event a request.
- Events dropped at the bound in a cluster whose reader is only briefly away, which would ask for the outbox on disk.

## Options considered

- **The SDK's HTTP client, one event a request.** Simpler code, but a busy node sends one request per workspace, secret and model each minute; a batch is one request.
- **Sending from the records with a cursor of the sink's own.** The host's `DELETE /v1/records` and the records' bound would then drop events the sink never took.
- **Every record as an event.** The seal failures and secret uses are the host's to read; a reader of model usage would have to skip them.
