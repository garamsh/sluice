package core

// Metrics is the port of the counts a collector reads beside the records (sluice ADR 0003 item 5,
// mvmd ADR 0118 items 6 and 16): the listeners count each connection, each value of a secret put
// in, and each LLM request with its tokens. What crosses it is a workspace, a
// secret by its caller and name, a listener, a host, a model or an outcome; never a value,
// a placeholder, a header, a path or a query, as no record holds one.
type Metrics interface {
	// Connection counts one connection or request of workspace's that came in on the listener via,
	// with its outcome: carried, intercepted, forwarded, failed or refused, or limited
	// for one closed because the workspace, or the gateway, holds as many as it may.
	Connection(workspace, via, outcome string)
	// SecretUse counts one value of u's secret put in a request to host.
	SecretUse(u Use, host string)
	// LLM counts one request of u's to model and the input and output tokens the model API
	// reported for it, and the request as one whose usage was not read whole when unread.
	LLM(u Use, model string, in, out int64, unread bool)
	// LimitedName says whether the addresses of the limited name are known (sluice ADR 0026).
	LimitedName(name string, known bool)
}
