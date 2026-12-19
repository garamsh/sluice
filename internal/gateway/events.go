package gateway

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

// EventsConfig names the sink the gateway sends its LLM records to as CloudEvents (sluice ADR 0006).
type EventsConfig struct {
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

// events holds the LLM records not yet taken by the sink and posts them, oldest first.
type events struct {
	conf  EventsConfig
	log   *slog.Logger
	epoch string
	wake  chan struct{}

	mu      sync.Mutex
	outbox  []egressapi.Record
	dropped int64
}

func newEvents(conf EventsConfig, epoch string, log *slog.Logger) *events {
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
	return &events{conf: conf, log: log, epoch: epoch, wake: make(chan struct{}, 1)}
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

// hold takes rec when it is an LLM record, dropping the oldest held past maxOutbox.
func (e *events) hold(rec egressapi.Record) {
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

// run posts what is held until ctx ends: at once when woken, every eventsEvery, and after a post
// the sink did not take, again after a wait that doubles from eventsFirstBackoff to eventsLastBackoff.
func (e *events) run(ctx context.Context) {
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
func (e *events) post(ctx context.Context) error {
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
func (e *events) taken(seq int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	i := 0
	for i < len(e.outbox) && e.outbox[i].Seq <= seq {
		i++
	}
	e.outbox = append([]egressapi.Record(nil), e.outbox[i:]...)
}

// send posts one batch and answers the sink's status.
func (e *events) send(ctx context.Context, batch []egressapi.Record) (int, error) {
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
func (e *events) eventOf(rec egressapi.Record) (event.Event, error) {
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
