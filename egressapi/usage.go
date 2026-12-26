package egressapi

import "time"

// LLMUsage is one workspace's use of one LLM secret for one model in one minute (UTC), as the
// gateway counts it from the answers' usage: the requests it carried, the tokens of the requests
// and of the answers, and the requests it refused for what they name (mvmd ADR 0111). It holds no
// prompt, answer, key or placeholder. It is the count mvmd ADR 0104 item 10's records take (#1031).
type LLMUsage struct {
	Workspace    string    `json:"workspace"`
	Secret       SecretRef `json:"secret"`
	Model        string    `json:"model"`
	Minute       time.Time `json:"minute"`
	Requests     int64     `json:"requests"`
	InputTokens  int64     `json:"inputTokens"`
	OutputTokens int64     `json:"outputTokens"`
	Refused      int64     `json:"refused"`
}
