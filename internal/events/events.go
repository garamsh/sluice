// Package events is the events sink's adapter (sluice ADR 0006, docs/architecture/structure.md
// §Ports): it takes the LLM usage and limits the inside's ledger numbers, holds them in an outbox
// of its own and posts them to one sink as CloudEvents in batches, translated to egressapi's
// records.
package events

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudevents/sdk-go/v2/event"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/roots"
)

const (
	// maxOutbox bounds the events the gateway holds for its sink: past it the oldest are dropped,
	// so a sink that does not take them cannot grow the gateway.
	maxOutbox = 10000
	// eventsEvery is how often the gateway posts what it holds when nothing wakes it sooner.
	eventsEvery = 5 * time.Second
	// eventsFirstBackoff and eventsLastBackoff bound the wait after a post the sink did not take.
	eventsFirstBackoff = time.Second
	eventsLastBackoff  = time.Minute
	// eventsTimeout bounds one post.
	eventsTimeout = 30 * time.Second
	// maxTokenBytes bounds the bearer token file read before each post.
	maxTokenBytes = 16 << 10
)

// Config names the sink the gateway sends its LLM records to as CloudEvents (sluice ADR 0006).
type Config struct {
	// URL is the sink, http or https; empty sends no event.
	URL string
	// TokenFile holds a bearer token sent with each post, read again before each so a projected
	// token that is rotated needs no restart; empty sends none.
	TokenFile string
	// Source is each event's source.
	Source string
	// Roots verifies an https sink's certificate, read again at each new connection so a sink that
	// re-issues its certificate needs no restart: the host's trust store when nil.
	Roots *roots.File
	// Client posts to the sink: one that verifies it with Roots and follows no redirect, with
	// eventsTimeout, when nil.
	Client *http.Client
	// Wait waits d or until ctx ends between posts: a timer when nil.
	Wait func(ctx context.Context, d time.Duration) error
}

// Sink holds the LLM records not yet taken by the sink and posts them, oldest first. It is the
// inside's core.Sink.
type Sink struct {
	conf  Config
	log   *slog.Logger
	epoch string
	wake  chan struct{}

	mu      sync.Mutex
	outbox  []egressapi.Record
	dropped int64
}

var _ core.Sink = (*Sink)(nil)

// New returns a Sink that posts to conf's sink, each event's id the ledger's epoch and the record's
// sequence, and logs what the sink did not take to log. Run posts what it holds.
func New(conf Config, epoch string, log *slog.Logger) *Sink {
	if conf.Client == nil {
		tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
		if conf.Roots != nil {
			// The sink's host is the one server these roots verify; a URL that does not parse names
			// none, and its handshake is refused.
			var host string
			if u, err := url.Parse(conf.URL); err == nil {
				host = u.Hostname()
			}
			tlsConf = conf.Roots.ClientConfig(host)
		}
		conf.Client = &http.Client{Timeout: eventsTimeout,
			Transport:     &http.Transport{Proxy: nil, TLSClientConfig: tlsConf},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if conf.Wait == nil {
		conf.Wait = wait
	}
	return &Sink{conf: conf, log: log, epoch: epoch, wake: make(chan struct{}, 1)}
}

func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Hold takes rec when it is an LLM record, as the control API names it, dropping the oldest held
// past maxOutbox.
func (e *Sink) Hold(rec core.Record) {
	e.hold(recordOf(rec))
}

// recordOf returns the control API's record of the ledger's LLM record rec, and one with neither
// LLMUsage nor LLMLimit for any other.
func recordOf(rec core.Record) egressapi.Record {
	out := egressapi.Record{Seq: rec.Seq}
	if u := rec.LLMUsage; u != nil {
		out.LLMUsage = &egressapi.LLMUsage{Workspace: u.Workspace, Secret: refOf(u.Secret), Model: u.Model, Minute: u.Minute,
			Requests: u.Requests, InputTokens: u.InputTokens, OutputTokens: u.OutputTokens, Refused: u.Refused}
	}
	if l := rec.LLMLimit; l != nil {
		out.LLMLimit = &egressapi.LLMLimit{Workspace: l.Workspace, Secret: refOf(l.Secret), Model: l.Model, Limit: limitOf(l.Limit),
			At: l.At, RetryAfter: l.RetryAfter}
	}
	return out
}

// refOf returns the control API's name of the secret r names.
func refOf(r core.SecretRef) egressapi.SecretRef {
	return egressapi.SecretRef{Caller: r.Caller, Name: r.Name}
}

// limitOf returns the control API's name of the limit l.
func limitOf(l core.Limit) string {
	switch l {
	case core.LimitRequestsPerMinute:
		return egressapi.LimitRequestsPerMinute
	case core.LimitTokensPerDay:
		return egressapi.LimitTokensPerDay
	}
	return string(l)
}

// hold takes rec when it is an LLM record, dropping the oldest held past maxOutbox.
func (e *Sink) hold(rec egressapi.Record) {
	if rec.LLMUsage == nil && rec.LLMLimit == nil {
		return
	}
	e.mu.Lock()
	e.outbox = append(e.outbox, rec)
	if over := len(e.outbox) - maxOutbox; over > 0 {
		e.outbox = append([]egressapi.Record(nil), e.outbox[over:]...)
		e.dropped += int64(over)
	}
	e.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Run posts what is held until ctx ends: at once when woken, every eventsEvery, and after a post
// the sink did not take, again after a wait that doubles from eventsFirstBackoff to eventsLastBackoff.
func (e *Sink) Run(ctx context.Context) {
	backoff := time.Duration(0)
	for {
		if err := e.post(ctx); err != nil {
			backoff = min(max(2*backoff, eventsFirstBackoff), eventsLastBackoff)
			e.log.Warn("egress events were not taken", "sink", e.conf.URL, "err", err, "retry_in", backoff)
			if e.conf.Wait(ctx, backoff) != nil {
				return
			}
			continue
		}
		backoff = 0
		select {
		case <-ctx.Done():
			return
		case <-e.wake:
		case <-time.After(eventsEvery):
		}
	}
}

// post sends the oldest held events, a batch at a time, until none is held or the sink does not
// take one. A batch the sink refuses as wrong (4xx but 408 and 429) is dropped and logged, as
// sending it again cannot help.
func (e *Sink) post(ctx context.Context) error {
	for {
		e.mu.Lock()
		batch := append([]egressapi.Record(nil), e.outbox[:min(egressapi.MaxEventsPerBatch, len(e.outbox))]...)
		dropped := e.dropped
		e.dropped = 0
		e.mu.Unlock()
		if dropped > 0 {
			e.log.Error("egress events were dropped: the sink did not take them in time", "sink", e.conf.URL, "dropped", dropped)
		}
		if len(batch) == 0 {
			return nil
		}
		status, err := e.send(ctx, batch)
		switch {
		case err != nil:
			return err
		case status >= 200 && status < 300:
		case status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests:
			e.log.Error("egress events were refused by the sink and dropped", "sink", e.conf.URL, "status", status, "events", len(batch))
		default:
			return fmt.Errorf("the sink answered %d", status)
		}
		e.taken(batch[len(batch)-1].Seq)
	}
}

// taken forgets the held events up to and including seq.
func (e *Sink) taken(seq int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	i := 0
	for i < len(e.outbox) && e.outbox[i].Seq <= seq {
		i++
	}
	e.outbox = append([]egressapi.Record(nil), e.outbox[i:]...)
}

// send posts one batch and answers the sink's status.
func (e *Sink) send(ctx context.Context, batch []egressapi.Record) (int, error) {
	out := make([]event.Event, 0, len(batch))
	for _, rec := range batch {
		ev, err := e.eventOf(rec)
		if err != nil {
			return 0, err
		}
		out = append(out, ev)
	}
	body, err := json.Marshal(out)
	if err != nil {
		return 0, fmt.Errorf("encode the events: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, eventsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.conf.URL, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build the post: %w", err)
	}
	req.Header.Set("Content-Type", egressapi.EventsContentType)
	if e.conf.TokenFile != "" {
		token, err := readToken(e.conf.TokenFile)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.conf.Client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// eventOf is rec as a CloudEvent (egressapi's events).
func (e *Sink) eventOf(rec egressapi.Record) (event.Event, error) {
	ev := event.New()
	ev.SetID(e.epoch + "-" + strconv.FormatInt(rec.Seq, 10))
	ev.SetSource(e.conf.Source)
	var data any
	switch {
	case rec.LLMUsage != nil:
		ev.SetType(egressapi.EventTypeLLMUsage)
		ev.SetSubject(rec.LLMUsage.Workspace)
		ev.SetTime(rec.LLMUsage.Minute.UTC())
		data = rec.LLMUsage
	default:
		ev.SetType(egressapi.EventTypeLLMLimit)
		ev.SetSubject(rec.LLMLimit.Workspace)
		ev.SetTime(rec.LLMLimit.At.UTC())
		data = rec.LLMLimit
	}
	if err := ev.SetData(event.ApplicationJSON, data); err != nil {
		return event.Event{}, fmt.Errorf("encode an event's data: %w", err)
	}
	if err := ev.Validate(); err != nil {
		return event.Event{}, fmt.Errorf("an event does not check: %w", err)
	}
	return ev, nil
}

// readToken reads the bearer token file, its content trimmed.
func readToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read the events token: %w", err)
	}
	defer func() { _ = f.Close() }()
	var b bytes.Buffer
	if _, err := b.ReadFrom(http.MaxBytesReader(nil, f, maxTokenBytes)); err != nil {
		return "", fmt.Errorf("read the events token: %w", err)
	}
	token := strings.TrimSpace(b.String())
	if token == "" {
		return "", errors.New("the events token file is empty")
	}
	return token, nil
}
