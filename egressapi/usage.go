package egressapi

import "time"

// LLMUsage is one workspace's use of one LLM secret for one model in one minute (UTC), as the
// gateway counts it from the answers' usage: the requests it carried that run a model (sluice ADR
// 0023), the tokens of the requests and of the answers, the requests it refused for what they name
// (mvmd ADR 0111), and the requests among Requests whose usage it did not read: sent and not
// answered, or answered 2xx with a usage not read whole. It holds no prompt, answer, key or
// placeholder. It is the count mvmd ADR 0104 item 10's records take (#1031).
type LLMUsage struct {
	Workspace    string    `json:"workspace"`
	Secret       SecretRef `json:"secret"`
	Model        string    `json:"model"`
	Minute       time.Time `json:"minute"`
	Requests     int64     `json:"requests"`
	InputTokens  int64     `json:"inputTokens"`
	OutputTokens int64     `json:"outputTokens"`
	Refused      int64     `json:"refused"`
	// UnreadRequests are the requests whose tokens InputTokens and OutputTokens hold only as far as
	// they were read, which may be none: a count with any of them is at least, not exactly.
	UnreadRequests int64 `json:"unreadRequests"`
}
