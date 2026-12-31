package provider

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// The times of the DiscardTokens stream, which token.proto states to a broker: the wait before it
// is opened again, doubled from the first to the longest, and the keepalive of its connection.
const (
	discardWaitFirst   = time.Second
	discardWaitLongest = 30 * time.Second
	discardPingAfter   = 30 * time.Second
	discardPingTimeout = 10 * time.Second
)

// followDiscards keeps a DiscardTokens stream open to the token broker until ctx ends. Once the
// broker has taken one, it drops every token when a stream ends or cannot be opened, since a word
// may have been missed; before that none can have been (sluice ADR 0034).
func (b *Broker) followDiscards(ctx context.Context) {
	defer close(b.discardsEnded)
	// logged is the code of the end last logged, so an end that repeats is not logged again.
	const none = codes.Code(^uint32(0))
	wait, logged := discardWaitFirst, none
	var taken, toldPings bool
	for {
		opened := time.Now()
		accepted, err := b.takeDiscards(ctx)
		if ctx.Err() != nil {
			return
		}
		code := status.Code(err)
		if errors.Is(err, io.EOF) {
			code = codes.OK
		}
		if accepted && !taken {
			taken, logged = true, none
		}
		without := code == codes.Unimplemented && !accepted
		if taken && !without {
			b.drop(func(core.BrokerKey) bool { return true })
		}
		// The message is read for this one cause and never logged: it is the broker's text.
		switch pings := strings.Contains(status.Convert(err).Message(), "too_many_pings"); {
		case pings && !toldPings:
			toldPings = true
			b.log.Warn("the token broker closed the connection over the gateway's keepalive pings (too_many_pings): "+
				"the broker's server must let a client ping every 20s while a stream is open "+
				"(grpc-go: keepalive.EnforcementPolicy MinTime of 20s or less; its default is 5m); "+
				"until it does, tokens are dropped at each such close and a dead connection is found later", "ping_after", discardPingAfter)
		case pings || code == logged:
		case without:
			b.log.Info("the token broker has no DiscardTokens: a token it ends is used until the gateway asks again")
		default:
			b.log.Warn("the token broker's DiscardTokens stream ended or could not be opened and is tried again", "code", code.String(), "tokens_dropped", taken)
		}
		logged = code
		if time.Since(opened) >= discardWaitLongest {
			wait, logged = discardWaitFirst, none
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, discardWaitLongest)
	}
}

// takeDiscards opens one DiscardTokens stream and answers each word on it, after the tokens it
// names are dropped, until the stream ends. accepted reports that the broker sent its response
// headers, which it does when it takes the stream.
func (b *Broker) takeDiscards(ctx context.Context) (accepted bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if ctx, err = b.authorize(ctx); err != nil {
		return false, err
	}
	stream, err := tokenv1.NewTokenBrokerClient(b.discards).DiscardTokens(ctx)
	if err != nil {
		return false, err
	}
	// Headers is nil where the broker ended the stream with a status alone, as for a method it
	// lacks; Recv reads that status.
	if headers, err := stream.Header(); err == nil && headers != nil {
		accepted = true
		b.drop(func(core.BrokerKey) bool { return true })
	}
	for {
		word, err := stream.Recv()
		if err != nil {
			return accepted, err
		}
		id := word.GetWorkspace().GetId()
		if id == "" {
			return accepted, status.Error(codes.InvalidArgument, "a word names no workspace")
		}
		b.drop(func(key core.BrokerKey) bool { return key.Workspace == id })
		// A Send that fails leaves the stream's status for Recv.
		if err := stream.Send(&tokenv1.DiscardTokensRequest{Number: word.GetNumber()}); err != nil {
			_, err = stream.Recv()
			return accepted, err
		}
	}
}

// drop drops the token, and the proof key made for it, of every key match holds, those being asked
// for among them.
func (b *Broker) drop(match func(core.BrokerKey) bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, s := range b.slots {
		if match(key) {
			s.dropped = true
			delete(b.slots, key)
		}
	}
}
