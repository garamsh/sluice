package provider

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/provider/brokertest"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// An answer sent before the drop looks the same from outside but for a moment no test can hit, so
// this holds the lock the drop takes and sees that no answer comes while it is held.
func TestBroker_AnswersAWordOnlyAfterTheDrop(t *testing.T) {
	streams := make(chan tokenv1.TokenBroker_DiscardTokensServer, 1)
	s := &brokertest.Server{Discards: func(stream tokenv1.TokenBroker_DiscardTokensServer) error {
		if err := stream.SendHeader(nil); err != nil {
			return err
		}
		streams <- stream
		<-stream.Context().Done()
		return nil
	}}
	b, err := NewBroker(brokertest.ServeUnix(t, s), "", "", slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	stream := <-streams

	answers := make(chan *tokenv1.DiscardTokensRequest)
	go func() {
		for {
			a, err := stream.Recv()
			if err != nil {
				return
			}
			answers <- a
		}
	}()
	word := &tokenv1.DiscardTokensResponse{Number: 1, Workspace: &tokenv1.Workspace{Id: "ws1"}}

	// A first word shows the drop at the headers is done, so the lock holds back this word's alone.
	require.NoError(t, stream.Send(word))
	<-answers
	b.mu.Lock()
	require.NoError(t, stream.Send(word))
	select {
	case <-answers:
		b.mu.Unlock()
		require.FailNow(t, "answered while the tokens could not be dropped")
	case <-time.After(300 * time.Millisecond):
	}
	b.mu.Unlock()
	assert.EqualValues(t, 1, (<-answers).GetNumber())
}
