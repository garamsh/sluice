package gateway

import (
	"maps"
	"sync"
	"time"
)

// limitedLog gathers what a workspace asked for above its limits into one log line for each
// Config.LimitedEvery, so that a workspace that keeps asking does not fill the log.
type limitedLog struct {
	mu sync.Mutex
	m  map[string]*limitedCount
}

// limitedCount is a line not yet written: its first refusal's record, and how many followed for
// each reason.
type limitedCount struct {
	rec     record
	reasons map[string]int
	timer   *time.Timer
}

// limited records one connection, query or request that rec's workspace may not have, for reason:
// counted at once, and logged with the others of its time.
func (g *Gateway) limited(rec record, reason string) {
	g.metrics.Connection(rec.workspace, rec.via, "limited")
	l := &g.limits
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.m[rec.workspace]
	if c == nil {
		c = &limitedCount{rec: rec, reasons: map[string]int{}}
		c.timer = time.AfterFunc(g.conf.LimitedEvery, func() { g.logLimited(rec.workspace) })
		l.m[rec.workspace] = c
	}
	c.reasons[reason]++
}

// logLimited writes the line of workspace, if one waits.
func (g *Gateway) logLimited(workspace string) {
	l := &g.limits
	l.mu.Lock()
	c := l.m[workspace]
	delete(l.m, workspace)
	l.mu.Unlock()
	if c == nil {
		return
	}
	c.timer.Stop()
	count := 0
	for n := range maps.Values(c.reasons) {
		count += n
	}
	from := []any{"source", c.rec.source.String()}
	if c.rec.socket != "" {
		from = []any{"socket", c.rec.socket}
	}
	g.conf.Log.Warn("egress refused", append(from, "workspace", workspace, "outcome", "limited", "count", count, "reasons", c.reasons)...)
}

// logEveryLimited writes every line that waits.
func (g *Gateway) logEveryLimited() {
	g.limits.mu.Lock()
	var waiting []string
	for w := range g.limits.m {
		waiting = append(waiting, w)
	}
	g.limits.mu.Unlock()
	for _, w := range waiting {
		g.logLimited(w)
	}
}
