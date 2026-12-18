package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// sink is an HTTP sink that answers status and keeps each body and Authorization it was posted.
type sink struct {
	mu      sync.Mutex
	status  int
	batches [][]map[string]any
	auth    []string
	types   []string
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var batch []map[string]any
	_ = json.Unmarshal(body, &batch)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches = append(s.batches, batch)
	s.auth = append(s.auth, r.Header.Get("Authorization"))
	s.types = append(s.types, r.Header.Get("Content-Type"))
	w.WriteHeader(s.status)
}

func (s *sink) setStatus(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

func (s *sink) posts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.batches)
}

func newSinkEvents(t *testing.T, s *sink, token string) *events {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	conf := EventsConfig{URL: srv.URL, Source: "/sluice/node-a"}
	if token != "" {
		conf.TokenFile = filepath.Join(t.TempDir(), "token")
		require.NoError(t, os.WriteFile(conf.TokenFile, []byte(token+"\n"), 0o600))
	}
	return newEvents(conf, "e1", slog.New(slog.DiscardHandler))
}

func TestEvents_PostsTheLLMRecordsAsCloudEventsAndForgetsWhatTheSinkTook(t *testing.T) {
	s := &sink{status: http.StatusAccepted}
	e := newSinkEvents(t, s, "projected")
	r := newRecords()
	r.epoch, r.sink = "e1", e.hold
	minute := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	r.use(use{"ns/sb", egressapi.SecretRef{Caller: "c", Name: "gh"}}, "a.example", minute)
	r.close(minute.Add(time.Minute), []egressapi.LLMUsage{{Workspace: "ns/sb", Secret: egressapi.SecretRef{Caller: "c", Name: "anthropic"},
		Model: "claude-sonnet", Minute: minute, Requests: 3, InputTokens: 100, OutputTokens: 40, Refused: 1}})
	r.add(egressapi.Record{LLMLimit: &egressapi.LLMLimit{Workspace: "ns/sb", Model: "claude-sonnet",
		Limit: egressapi.LimitRequestsPerMinute, At: minute.Add(90 * time.Second), RetryAfter: minute.Add(2 * time.Minute)}})

	require.NoError(t, e.post(context.Background()))
	require.Equal(t, 1, s.posts(), "the records go in one batch")
	batch := s.batches[0]
	require.Len(t, batch, 2, "a SecretUse is no event")
	assert.Equal(t, "Bearer projected", s.auth[0])
	assert.Equal(t, egressapi.EventsContentType, s.types[0])
	usage := batch[0]
	assert.Equal(t, "1.0", usage["specversion"])
	assert.Equal(t, egressapi.EventTypeLLMUsage, usage["type"])
	assert.Equal(t, "e1-2", usage["id"], "the id is the epoch and the record's sequence")
	assert.Equal(t, "/sluice/node-a", usage["source"])
	assert.Equal(t, "ns/sb", usage["subject"])
	assert.Equal(t, "2026-12-18T10:00:00Z", usage["time"])
	data, ok := usage["data"].(map[string]any)
	require.True(t, ok, "data is the record's JSON object")
	assert.EqualValues(t, 3, data["requests"])
	assert.EqualValues(t, 40, data["outputTokens"])
	assert.Equal(t, egressapi.EventTypeLLMLimit, batch[1]["type"])
	assert.Equal(t, "2026-12-18T10:01:30Z", batch[1]["time"])

	require.NoError(t, e.post(context.Background()))
	assert.Equal(t, 1, s.posts(), "what the sink took is not posted again")
}

func TestEvents_KeepsWhatTheSinkDidNotTakeAndDropsARefusedBatch(t *testing.T) {
	s := &sink{status: http.StatusServiceUnavailable}
	e := newSinkEvents(t, s, "")
	e.hold(egressapi.Record{Seq: 1, LLMLimit: &egressapi.LLMLimit{Workspace: "w"}})
	require.Error(t, e.post(context.Background()))
	assert.Empty(t, s.auth[0], "no token file sends no Authorization")

	s.setStatus(http.StatusOK)
	require.NoError(t, e.post(context.Background()))
	require.Equal(t, 2, s.posts())
	assert.Equal(t, "e1-1", s.batches[1][0]["id"], "the event the sink did not take is posted again as it was")

	s.setStatus(http.StatusBadRequest)
	e.hold(egressapi.Record{Seq: 2, LLMLimit: &egressapi.LLMLimit{Workspace: "w"}})
	require.NoError(t, e.post(context.Background()), "a batch the sink refuses as wrong is dropped")
	e.mu.Lock()
	defer e.mu.Unlock()
	assert.Empty(t, e.outbox)
}

func TestEvents_HoldBoundsTheOutboxAndBatchesBoundThePost(t *testing.T) {
	s := &sink{status: http.StatusOK}
	e := newSinkEvents(t, s, "")
	for i := range maxOutbox + 3 {
		e.hold(egressapi.Record{Seq: int64(i + 1), LLMUsage: &egressapi.LLMUsage{Workspace: "w"}})
	}
	e.mu.Lock()
	assert.Len(t, e.outbox, maxOutbox)
	assert.EqualValues(t, 4, e.outbox[0].Seq, "the oldest are dropped first")
	assert.EqualValues(t, 3, e.dropped)
	e.mu.Unlock()

	require.NoError(t, e.post(context.Background()))
	assert.Equal(t, maxOutbox/egressapi.MaxEventsPerBatch, s.posts())
	for _, b := range s.batches {
		assert.LessOrEqual(t, len(b), egressapi.MaxEventsPerBatch)
	}
}
