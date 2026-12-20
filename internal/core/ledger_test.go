package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecords_AReadRepeatsUntilTheHostForgetsAndAnotherEpochReadsAll(t *testing.T) {
	r := NewLedger(NewEpoch(), nil)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	u := Use{"m-a", SecretRef{Caller: "alice", Name: "github"}}
	r.Use(u, "a.example", now)
	r.Use(u, "b.example", now)
	r.Close(now.Add(time.Minute), []Usage{{Workspace: "m-a", Model: "m"}})

	all := r.After("", 0)
	require.Len(t, all.Records, 3)
	assert.Equal(t, all, r.After(all.Epoch, 0), "a read repeated after a lost answer returns the same")
	assert.Len(t, r.After(all.Epoch, 1).Records, 2)
	assert.Len(t, r.After("another", 2).Records, 3, "an epoch the gateway does not have reads from the start")

	r.Forget("another", 3)
	assert.Len(t, r.After(all.Epoch, 0).Records, 3, "another epoch forgets none")
	r.Forget(all.Epoch, 2)
	left := r.After(all.Epoch, 0)
	require.Len(t, left.Records, 1)
	assert.EqualValues(t, 3, left.Records[0].Seq, "numbers are not reused")
	assert.NotNil(t, left.Records[0].LLMUsage)
}

func TestRecords_AreBoundedAndForgetTheOldestFirst(t *testing.T) {
	r := NewLedger(NewEpoch(), nil)
	for range maxRecords + 5 {
		r.Add(Record{LLMLimit: &LimitHit{}})
	}
	all := r.After("", 0)
	assert.Len(t, all.Records, maxRecordsAnswer, "one read answers a bounded count")
	assert.EqualValues(t, 6, all.Records[0].Seq)
	assert.Len(t, r.held, maxRecords)
}

func TestRecords_ASealThatDoesNotOpenIsRecordedOncePerTableThatLacksIt(t *testing.T) {
	r := NewLedger(NewEpoch(), nil)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	k := Use{"m-a", SecretRef{Caller: "alice", Name: "github"}}
	r.Seals(now, map[Use]string{k: "the sealed value does not open"})
	r.Seals(now, map[Use]string{k: "the sealed value does not open"})
	require.Len(t, r.After("", 0).Records, 1, "the same table again adds none")
	r.Seals(now, nil)
	r.Seals(now, map[Use]string{k: "the sealed value does not open"})
	got := r.After("", 0).Records
	require.Len(t, got, 2, "a seal that opened and fails again is recorded again")
	assert.Equal(t, "the sealed value does not open", got[1].SealFailure.Reason)
	assert.Equal(t, "m-a", got[1].SealFailure.Workspace)
}

// held stands in for the events sink: the records it was handed.
type held struct{ records []Record }

func (h *held) Hold(r Record) { h.records = append(h.records, r) }

func TestLedger_HandsEachRecordToItsSinkAsItIsNumbered(t *testing.T) {
	sink := &held{}
	r := NewLedger("e1", sink)
	assert.Equal(t, "e1", r.Epoch())
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	r.Use(Use{"m-a", SecretRef{Caller: "alice", Name: "github"}}, "a.example", now)
	assert.Empty(t, sink.records, "a use is handed on once its minute ends")
	r.Close(now.Add(time.Minute), []Usage{{Workspace: "m-a", Model: "m"}})
	r.Add(Record{LLMLimit: &LimitHit{Workspace: "m-a", Limit: LimitTokensPerDay}})
	require.Len(t, sink.records, 3)
	for i, rec := range sink.records {
		assert.EqualValues(t, i+1, rec.Seq, "each record is handed on with its sequence")
	}
	assert.NotNil(t, sink.records[0].SecretUse)
	assert.NotNil(t, sink.records[1].LLMUsage)
	assert.Equal(t, LimitTokensPerDay, sink.records[2].LLMLimit.Limit)
	assert.Equal(t, r.After("e1", 0).Records, sink.records, "the sink is handed what the host reads")
}
