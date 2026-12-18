package egressapi

// The CloudEvents the gateway sends to the sink its caller names (sluice ADR 0006): each LLMUsage
// and each LLMLimit record, one event each, in the JSON event format, sent in batches of the
// CloudEvents JSON batch format over HTTP.
//
//   - type is EventTypeLLMUsage or EventTypeLLMLimit, and data, of datacontenttype
//     application/json, is the record's LLMUsage or LLMLimit as GET RecordsPath answers it;
//   - id is the gateway's epoch and the record's sequence, "<epoch>-<seq>", unique for its source,
//     so a reader that keeps the source and id of the events it took drops an event sent again;
//   - source is the gateway's, which its caller names;
//   - subject is the record's workspace;
//   - time is when the record's count happened: an LLMUsage's minute, an LLMLimit's At.
//
// An event holds no prompt, answer, key, placeholder, header, path or query, as a record holds none.
const (
	EventTypeLLMUsage = "sh.garam.sluice.llm.usage"
	EventTypeLLMLimit = "sh.garam.sluice.llm.limit"
	// EventsContentType is the content type of the body the gateway posts to its sink: a JSON
	// array of events in the CloudEvents JSON format.
	EventsContentType = "application/cloudevents-batch+json"
	// MaxEventsPerBatch bounds the events one post to the sink carries.
	MaxEventsPerBatch = 100
)
