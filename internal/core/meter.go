package core

import (
	"slices"
	"sync"
	"time"
)

// Meter holds, in memory, each workspace's use of each LLM secret: the
// per-minute counts of each model that have not been taken yet. A restart of
// the gateway starts them again (mvmd ADR 0111).
type Meter struct {
	mu      sync.Mutex
	minutes map[minuteKey]*Usage
}

// Use is one workspace's use of one secret.
type Use struct {
	Workspace string
	Secret    SecretRef
}

// Usage is what one workspace's requests through one LLM secret, for one model, took in one
// minute: the requests carried, the input and output tokens their answers counted, the requests
// refused, and the carried requests whose answer's usage was not read whole, whose tokens the counts
// hold only as far as they were read.
type Usage struct {
	Workspace    string
	Secret       SecretRef
	Model        string
	Minute       time.Time
	Requests     int64
	InputTokens  int64
	OutputTokens int64
	Refused      int64
	// UnreadRequests is among Requests.
	UnreadRequests int64
}

type minuteKey struct {
	Use
	model  string
	minute time.Time
}

// NewMeter returns a Meter that has counted nothing.
func NewMeter() *Meter {
	return &Meter{minutes: map[minuteKey]*Usage{}}
}

// Refuse counts a request of u for model at now that the gateway refused for what it names.
func (m *Meter) Refuse(u Use, model string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.usage(u, model, now).Refused++
}

// Count adds a carried request of u for model at now, and the tokens its answer's usage counts.
// unread is a successful answer whose usage was not read whole.
func (m *Meter) Count(u Use, model string, now time.Time, in, out int64, unread bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.usage(u, model, now)
	c.Requests++
	c.InputTokens += in
	c.OutputTokens += out
	if unread {
		c.UnreadRequests++
	}
}

// usage returns the counts of u for model in now's minute, which it starts when there are none.
func (m *Meter) usage(u Use, model string, now time.Time) *Usage {
	k := minuteKey{u, model, now.Truncate(time.Minute)}
	c := m.minutes[k]
	if c == nil {
		c = &Usage{Workspace: u.Workspace, Secret: u.Secret, Model: model, Minute: k.minute}
		m.minutes[k] = c
	}
	return c
}

// Take returns, and forgets, the counts of every minute that ended by now, ordered by minute,
// workspace, secret and model.
func (m *Meter) Take(now time.Time) []Usage {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := now.Truncate(time.Minute)
	var out []Usage
	for k, c := range m.minutes {
		if k.minute.Before(current) {
			out = append(out, *c)
			delete(m.minutes, k)
		}
	}
	slices.SortFunc(out, func(a, b Usage) int {
		if c := a.Minute.Compare(b.Minute); c != 0 {
			return c
		}
		for _, c := range [][2]string{{a.Workspace, b.Workspace}, {a.Secret.String(), b.Secret.String()}, {a.Model, b.Model}} {
			if c[0] != c[1] {
				if c[0] < c[1] {
					return -1
				}
				return 1
			}
		}
		return 0
	})
	return out
}
