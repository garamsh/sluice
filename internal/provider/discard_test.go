package provider_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/provider/brokertest"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// held is one DiscardTokens stream the fake broker holds until end is sent what it returns.
type held struct {
	stream tokenv1.TokenBroker_DiscardTokensServer
	at     time.Time
	end    chan error
}

// holdDiscards makes s take each DiscardTokens stream, sending its headers at once, and returns the
// streams as they are opened.
func holdDiscards(s *brokertest.Server) <-chan *held {
	opened := make(chan *held, 16)
	s.Discards = func(stream tokenv1.TokenBroker_DiscardTokensServer) error {
		h := &held{stream: stream, at: time.Now(), end: make(chan error)}
		if err := stream.SendHeader(nil); err != nil {
			return err
		}
		opened <- h
		select {
		case err := <-h.end:
			return err
		case <-stream.Context().Done():
			return nil
		}
	}
	return opened
}

func next(t *testing.T, opened <-chan *held) *held {
	t.Helper()
	select {
	case h := <-opened:
		return h
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the gateway opened no stream")
		return nil
	}
}

func (h *held) send(t *testing.T, number uint64, workspace string) {
	t.Helper()
	require.NoError(t, h.stream.Send(&tokenv1.DiscardTokensResponse{Number: number,
		Workspace: &tokenv1.Workspace{Id: workspace, Sandbox: &tokenv1.Sandbox{Uid: "another"}}}))
}

// discard sends a word for workspace and waits for its answer.
func (h *held) discard(t *testing.T, number uint64, workspace string) {
	t.Helper()
	h.send(t, number, workspace)
	got := make(chan *tokenv1.DiscardTokensRequest, 1)
	go func() {
		a, _ := h.stream.Recv()
		got <- a
	}()
	select {
	case a := <-got:
		require.NotNil(t, a, "the stream ended with no answer")
		require.Equal(t, number, a.GetNumber())
	case <-time.After(10 * time.Second):
		require.FailNow(t, "no answer")
	}
}

// serve returns a Broker of s at a Unix socket, which logs to log.
func serve(t *testing.T, s *brokertest.Server, tokenFile string, log *slog.Logger) *provider.Broker {
	b, err := provider.NewBroker(brokertest.ServeUnix(t, s), tokenFile, "", log)
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func token(t *testing.T, b *provider.Broker, key core.BrokerKey) string {
	t.Helper()
	got, err := b.Token(t.Context(), key, time.Now())
	require.NoError(t, err)
	return got.Token
}

func TestBroker_DropsEveryTokenOfTheWorkspaceAWordNames(t *testing.T) {
	s := &brokertest.Server{}
	opened := holdDiscards(s)
	b := serve(t, s, "", discard)
	h := next(t, opened)
	h.discard(t, 1, "nobody") // a workspace the gateway does not know is answered too

	other := clusterKey
	other.Connection, other.Principal = "slack", "bot:bob"
	neighbour := clusterKey
	neighbour.Workspace = "ws2"
	first, second, kept := token(t, b, clusterKey), token(t, b, other), token(t, b, neighbour)

	h.discard(t, 2, clusterKey.Workspace)
	assert.NotEqual(t, first, token(t, b, clusterKey))
	assert.NotEqual(t, second, token(t, b, other), "another connection and principal of the workspace")
	assert.Equal(t, kept, token(t, b, neighbour), "another workspace's token is held")
}

func TestBroker_KeepsNoTokenAskedForBeforeAWordAndAnsweredAfterIt(t *testing.T) {
	asked, release := make(chan struct{}), make(chan struct{})
	s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
		if n == 1 {
			close(asked)
			<-release
		}
		return brokertest.Default(n), nil
	}}
	opened := holdDiscards(s)
	b := serve(t, s, "", discard)
	h := next(t, opened)
	h.discard(t, 1, "nobody")

	got := make(chan string, 2)
	ask := func() {
		issued, err := b.Token(context.Background(), clusterKey, time.Now())
		assert.NoError(t, err)
		got <- issued.Token
	}
	go ask()
	<-asked
	go ask() // waits for the call under way
	time.Sleep(100 * time.Millisecond)
	h.discard(t, 2, clusterKey.Workspace) // answered while the call is under way
	close(release)

	assert.Equal(t, brokertest.Marker+"2", <-got)
	assert.Equal(t, brokertest.Marker+"2", <-got)
	assert.Len(t, s.Requests(), 2, "both requests share the one call made again")
}

func TestBroker_DropsItsTokensWhenTheStreamEndsAndOpensItWithAGrowingWait(t *testing.T) {
	s := &brokertest.Server{}
	opened := holdDiscards(s)
	b := serve(t, s, "", discard)
	h := next(t, opened)
	h.discard(t, 1, "nobody")
	first := token(t, b, clusterKey)

	ended := time.Now()
	h.end <- nil
	require.Eventually(t, func() bool { return token(t, b, clusterKey) != first }, 500*time.Millisecond, 10*time.Millisecond,
		"dropped at the end, before the stream is open again")
	between := token(t, b, clusterKey)

	second := next(t, opened)
	assert.GreaterOrEqual(t, second.at.Sub(ended), 900*time.Millisecond)
	second.discard(t, 2, "nobody")
	assert.NotEqual(t, between, token(t, b, clusterKey), "a token issued between streams is dropped when the next is taken")

	ended = time.Now()
	second.end <- nil
	third := next(t, opened)
	assert.GreaterOrEqual(t, third.at.Sub(ended), 1900*time.Millisecond, "the wait doubles")
}

func TestBroker_EndsTheStreamAtAWordThatNamesNoWorkspace(t *testing.T) {
	s := &brokertest.Server{}
	opened := holdDiscards(s)
	b := serve(t, s, "", discard)
	h := next(t, opened)

	h.send(t, 1, "")
	_, err := h.stream.Recv()
	require.Error(t, err, "the stream ends with no answer")
	next(t, opened).discard(t, 2, "nobody")
	assert.NotEmpty(t, token(t, b, clusterKey), "nothing else ends")
}

func TestBroker_ReusesItsTokenFromABrokerWithoutDiscardTokens(t *testing.T) {
	var streams atomic.Int32
	s := &brokertest.Server{Options: []grpc.ServerOption{grpc.StreamInterceptor(
		func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			streams.Add(1)
			return h(srv, ss)
		})}}
	var log syncLog
	b := serve(t, s, "", slog.New(slog.NewTextHandler(&log, nil)))
	first := token(t, b, clusterKey)

	require.Eventually(t, func() bool { return streams.Load() >= 3 }, 10*time.Second, 10*time.Millisecond, "the stream is tried again")
	assert.Equal(t, first, token(t, b, clusterKey))
	assert.Len(t, s.Requests(), 1)
	assert.Equal(t, 1, strings.Count(log.String(), "\n"), log.String())
}

func TestBroker_KeepsItsTokenWhileABrokerWithoutDiscardTokensRestarts(t *testing.T) {
	dir, err := os.MkdirTemp("", "broker")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "broker.sock")
	s := &brokertest.Server{}
	start := func() *grpc.Server {
		l, err := net.Listen("unix", path)
		require.NoError(t, err)
		srv := grpc.NewServer()
		tokenv1.RegisterTokenBrokerServer(srv, s)
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(srv.Stop)
		return srv
	}
	srv := start()
	var log syncLog
	b, err := provider.NewBroker("unix://"+path, "", "", slog.New(slog.NewTextHandler(&log, nil)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	first := token(t, b, clusterKey)

	srv.Stop()
	require.Eventually(t, func() bool { return strings.Contains(log.String(), "code=Unavailable") },
		10*time.Second, 10*time.Millisecond, "a stream could not be opened")
	assert.Equal(t, first, token(t, b, clusterKey), "while the broker is away")

	start()
	assert.Equal(t, first, token(t, b, clusterKey), "once it is back")
	assert.Len(t, s.Requests(), 1)
}

func TestBroker_DropsItsTokensWhenAStreamCannotBeOpenedAfterTheBrokerTookOne(t *testing.T) {
	var streams atomic.Int32
	taken := make(chan *held, 1)
	asked, refuse := make(chan struct{}), make(chan struct{})
	s := &brokertest.Server{}
	s.Discards = func(stream tokenv1.TokenBroker_DiscardTokensServer) error {
		switch streams.Add(1) {
		case 1:
			h := &held{stream: stream, end: make(chan error)}
			if err := stream.SendHeader(nil); err != nil {
				return err
			}
			taken <- h
			return <-h.end
		case 2:
			close(asked)
			<-refuse
			return status.Error(codes.Unavailable, "not now")
		default: // never taken, so that the refusal alone can have dropped the token
			<-stream.Context().Done()
			return nil
		}
	}
	b := serve(t, s, "", discard)
	h := next(t, taken)
	h.discard(t, 1, "nobody")
	h.end <- nil
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the gateway opened no second stream")
	}
	between := token(t, b, clusterKey)
	require.Equal(t, between, token(t, b, clusterKey), "held while the second stream is not yet refused")

	close(refuse)
	assert.Eventually(t, func() bool { return token(t, b, clusterKey) != between }, 10*time.Second, 10*time.Millisecond)
}

func TestBroker_SendsItsTokenFileOnTheStream(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(file, []byte("sa-token\n"), 0o600))
	s := &brokertest.Server{}
	opened := holdDiscards(s)
	serve(t, s, file, discard)

	md, _ := metadata.FromIncomingContext(next(t, opened).stream.Context())
	assert.Equal(t, []string{"Bearer sa-token"}, md.Get("authorization"))
}

func TestBroker_HoldsBackABrokerThatDoesNotReadTheAnswers(t *testing.T) {
	// Windows of a fixed size, so what the streams buffer does not grow with what is sent.
	s := &brokertest.Server{Options: []grpc.ServerOption{grpc.InitialWindowSize(1 << 16), grpc.InitialConnWindowSize(1 << 16)}}
	opened := holdDiscards(s)
	serve(t, s, "", discard)
	h := next(t, opened)

	const words = 40000
	id := strings.Repeat("w", 4096)
	var sent atomic.Int32
	go func() {
		for i := range words {
			if h.stream.Send(&tokenv1.DiscardTokensResponse{Number: 1<<63 + uint64(i), Workspace: &tokenv1.Workspace{Id: id}}) != nil {
				return
			}
			sent.Add(1)
		}
	}()
	var last int32
	require.Eventually(t, func() bool {
		now := sent.Load()
		stalled := now == last && now > 0
		last = now
		return stalled
	}, 30*time.Second, time.Second)
	assert.Less(t, last, int32(words*3/4), "the gateway takes no more words than its answers go out")

	go func() {
		for {
			if _, err := h.stream.Recv(); err != nil {
				return
			}
		}
	}()
	assert.Eventually(t, func() bool { return sent.Load() == words }, 60*time.Second, 100*time.Millisecond, "read the answers and the rest goes")
}

// Neither message of the stream has a field that could carry a token.
func TestDiscardTokens_MessagesHoldANumberAndAWorkspaceAlone(t *testing.T) {
	names := func(d protoreflect.MessageDescriptor) (out []string) {
		for i := range d.Fields().Len() {
			out = append(out, string(d.Fields().Get(i).Name()))
		}
		return out
	}
	assert.Equal(t, []string{"number", "workspace"}, names((&tokenv1.DiscardTokensResponse{}).ProtoReflect().Descriptor()))
	assert.Equal(t, []string{"number"}, names((&tokenv1.DiscardTokensRequest{}).ProtoReflect().Descriptor()))
}

// muting is a TCP relay to target that, once muted, carries nothing either way and closes nothing,
// as a network path that stops answering does.
func muting(t *testing.T, target string) (addr string, muted *atomic.Bool) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	muted = &atomic.Bool{}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	relay := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 && !muted.Load() {
				_, _ = dst.Write(buf[:n])
			}
			if err != nil {
				if !muted.Load() {
					_ = dst.Close()
				}
				return
			}
		}
	}
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, in, out)
			mu.Unlock()
			go relay(out, in)
			go relay(in, out)
		}
	}()
	return l.Addr().String(), muted
}

func TestBroker_DropsItsTokensWithin40sOfAConnectionThatStopsAnswering(t *testing.T) {
	t.Parallel()
	s := &brokertest.Server{}
	opened := holdDiscards(s)
	target, ca := brokertest.ServeTLS(t, s)
	addr, muted := muting(t, strings.TrimPrefix(target, "dns:///"))
	b, err := provider.NewBroker("dns:///"+addr, "", ca, discard)
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	next(t, opened).discard(t, 1, "nobody")
	token(t, b, clusterKey)

	muted.Store(true)
	since := time.Now()
	// A held token is answered with no call; a dropped one needs a call, which cannot be made.
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err := b.Token(ctx, clusterKey, time.Now())
		return err != nil
	}, 45*time.Second, 500*time.Millisecond)
	assert.Greater(t, time.Since(since), 25*time.Second, "dropped for the unanswered ping, not before one is due")
}

// The policy token.proto asks of a broker against grpc-go's default, which the fourth ping breaks.
func TestBroker_SaysWhyWhenTheBrokerClosesOverItsPings(t *testing.T) {
	t.Parallel()
	strict := &brokertest.Server{Options: []grpc.ServerOption{grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{})}}
	allows := &brokertest.Server{}
	strictStreams, allowsStreams := holdDiscards(strict), holdDiscards(allows)
	var strictLog, allowsLog syncLog
	serve(t, strict, "", slog.New(slog.NewTextHandler(&strictLog, nil)))
	serve(t, allows, "", slog.New(slog.NewTextHandler(&allowsLog, nil)))
	next(t, strictStreams)
	next(t, allowsStreams)

	require.Eventually(t, func() bool { return strings.Contains(strictLog.String(), "too_many_pings") }, 150*time.Second, time.Second)
	assert.Contains(t, strictLog.String(), "MinTime of 20s or less")
	assert.Equal(t, 1, strings.Count(strictLog.String(), "\n"), strictLog.String())
	assert.Empty(t, allowsLog.String(), "a broker that allows the pings keeps its stream")
	assert.Empty(t, allowsStreams)
}

// syncLog is a log the broker's goroutine writes while a test reads it.
type syncLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

var _ io.Writer = (*syncLog)(nil)

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
