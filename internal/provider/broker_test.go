package provider_test

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/provider/brokertest"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

var clusterKey = core.BrokerKey{Workspace: "ws1", Sandbox: core.Sandbox{Namespace: "team-a", Name: "bot-1", UID: "uid-1"},
	Principal: "bot:alice", Connection: "github"}

// brokers serves s at a Unix socket and over TLS, and returns a Broker of each, by name, whose
// token file is tokenFile.
func brokers(t *testing.T, s *brokertest.Server, tokenFile string) map[string]*provider.Broker {
	unix := brokertest.ServeUnix(t, s)
	tcp, ca := brokertest.ServeTLS(t, s)
	out := map[string]*provider.Broker{}
	for name, args := range map[string][2]string{"unix": {unix, ""}, "tcp": {tcp, ca}} {
		b, err := provider.NewBroker(args[0], tokenFile, args[1], discard)
		require.NoError(t, err)
		t.Cleanup(func() { _ = b.Close() })
		out[name] = b
	}
	return out
}

func TestBroker_AsksForATokenAndReusesItForFiveMinutesAtMost(t *testing.T) {
	s := &brokertest.Server{}
	for name, b := range brokers(t, s, "") {
		t.Run(name, func(t *testing.T) {
			before := len(s.Requests())
			now := time.Now()
			got, err := b.Token(t.Context(), clusterKey, now)
			require.NoError(t, err)
			assert.Equal(t, "Bearer "+got.Token, got.HeaderValue())
			assert.Equal(t, "Authorization", got.Header)
			assert.True(t, got.Allows("api.github.com", 443))
			assert.False(t, got.Allows("api.github.com", 80))

			again, err := b.Token(t.Context(), clusterKey, now.Add(provider.BrokerReuse-time.Second))
			require.NoError(t, err)
			assert.Equal(t, got.Token, again.Token, "reused within five minutes")
			require.Len(t, s.Requests(), before+1)

			later, err := b.Token(t.Context(), clusterKey, now.Add(provider.BrokerReuse))
			require.NoError(t, err)
			assert.NotEqual(t, got.Token, later.Token, "asked again once five minutes have passed, though it expires in an hour")
			reqs := s.Requests()
			require.Len(t, reqs, before+2)
			r := reqs[before]
			assert.Equal(t, "github", r.GetConnection())
			assert.Equal(t, "bot:alice", r.GetPrincipal())
			assert.Equal(t, "team-a", r.GetWorkspace().GetSandbox().GetNamespace())
			assert.Equal(t, "bot-1", r.GetWorkspace().GetSandbox().GetName())
			assert.Equal(t, "uid-1", r.GetWorkspace().GetSandbox().GetUid())
			assert.Equal(t, "", s.Auth()[before], "no token file sends no authorization")

			pc := core.BrokerKey{Workspace: "ws1", Connection: "github"}
			_, err = b.Token(t.Context(), pc, now)
			require.NoError(t, err)
			assert.Nil(t, s.Requests()[before+2].GetWorkspace().GetSandbox(), "a PC's workspace names no Sandbox")
			assert.Len(t, s.Requests(), before+3, "another key is asked for apart")
		})
	}
}

func TestBroker_NamesAContainerAndNoSandbox(t *testing.T) {
	s := &brokertest.Server{}
	for name, b := range brokers(t, s, "") {
		t.Run(name, func(t *testing.T) {
			before := len(s.Requests())
			key := core.BrokerKey{Workspace: "c-1", Connection: "github",
				Container: core.Container{PodUID: "pod-uid-1", Name: "brain", Namespace: "team-a", Pod: "body-1"}}
			_, err := b.Token(t.Context(), key, time.Now())
			require.NoError(t, err)
			w := s.Requests()[before].GetWorkspace()
			assert.Equal(t, "c-1", w.GetId())
			c := w.GetContainer()
			assert.Equal(t, []string{"pod-uid-1", "brain", "team-a", "body-1"}, []string{c.GetPodUid(), c.GetName(), c.GetNamespace(), c.GetPod()})
			assert.Nil(t, w.GetSandbox())

			_, err = b.Token(t.Context(), clusterKey, time.Now())
			require.NoError(t, err)
			assert.Nil(t, s.Requests()[before+1].GetWorkspace().GetContainer(), "a Sandbox's request names no container")
		})
	}
}

func TestBroker_AsksAgainOnceATokenExpiresBeforeFiveMinutes(t *testing.T) {
	now := time.Now()
	s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
		a := brokertest.Default(n)
		a.ExpiresAt = timestamppb.New(now.Add(time.Minute))
		return a, nil
	}}
	b := brokers(t, s, "")["unix"]
	_, err := b.Token(t.Context(), clusterKey, now)
	require.NoError(t, err)
	_, err = b.Token(t.Context(), clusterKey, now.Add(59*time.Second))
	require.NoError(t, err)
	assert.Len(t, s.Requests(), 1)
	_, err = b.Token(t.Context(), clusterKey, now.Add(time.Minute))
	assert.ErrorContains(t, err, "already expired", "the broker's answer at the time it expires is no token")
	assert.Len(t, s.Requests(), 2)
}

func TestBroker_RereadsTheTokenFileBeforeEachCall(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	s := &brokertest.Server{}
	for name, b := range brokers(t, s, file) {
		t.Run(name, func(t *testing.T) {
			before := len(s.Auth())
			require.NoError(t, os.WriteFile(file, []byte("sa-token-1\n"), 0o600))
			now := time.Now()
			_, err := b.Token(t.Context(), clusterKey, now)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(file, []byte("sa-token-2"), 0o600))
			_, err = b.Token(t.Context(), clusterKey, now.Add(provider.BrokerReuse))
			require.NoError(t, err)
			assert.Equal(t, []string{"Bearer sa-token-1", "Bearer sa-token-2"}, s.Auth()[before:], "the file is read again before each call")

			require.NoError(t, os.Remove(file))
			_, err = b.Token(t.Context(), clusterKey, now.Add(2*provider.BrokerReuse))
			assert.ErrorContains(t, err, "token file")
			assert.Len(t, s.Auth(), before+2, "no call is made without the token")
		})
	}
}

func TestBroker_RefusesByTheBrokersCodeAndNeverQuotesItsMessage(t *testing.T) {
	tests := []struct {
		code   codes.Code
		reason string
	}{
		{codes.PermissionDenied, "(PermissionDenied)"},
		{codes.NotFound, "no such connection (NotFound)"},
		{codes.FailedPrecondition, "expired or was revoked (FailedPrecondition)"},
		{codes.Unavailable, "could not be reached (Unavailable)"},
		{codes.Internal, "the token broker failed (Internal)"},
	}
	for _, tt := range tests {
		t.Run(tt.code.String(), func(t *testing.T) {
			s := &brokertest.Server{Answer: func(int, *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
				return nil, status.Error(tt.code, "MESSAGE "+brokertest.Marker)
			}}
			_, err := brokers(t, s, "")["unix"].Token(t.Context(), clusterKey, time.Now())
			var e *provider.Error
			require.ErrorAs(t, err, &e)
			assert.Contains(t, e.Reason, tt.reason)
			assert.NotContains(t, e.Reason, "MESSAGE")
		})
	}
}

func TestBroker_TrustsTheRootsTheCAFileHoldsAtEachNewConnection(t *testing.T) {
	s := &brokertest.Server{}
	srv := brokertest.ServeRotatingTLS(t, s)
	dir := t.TempDir()
	caFile, staleFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "stale.pem")
	require.NoError(t, os.WriteFile(caFile, srv.Root, 0o600))
	require.NoError(t, os.WriteFile(staleFile, srv.Root, 0o600))
	b, err := provider.NewBroker(srv.Target, "", caFile, discard)
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	stale, err := provider.NewBroker(srv.Target, "", staleFile, discard)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stale.Close() })

	now := time.Now()
	_, err = b.Token(t.Context(), clusterKey, now)
	require.NoError(t, err, "the root the CA file holds at start")
	_, err = stale.Token(t.Context(), clusterKey, now)
	require.NoError(t, err)

	// The broker re-issues its certificate under a new root, put in the CA file, and its
	// connections close, as at a connector's restart. Each call asks again: the token is not reused.
	srv.Rotate(t)
	require.NoError(t, os.WriteFile(caFile, srv.Root, 0o600))
	asks := func(br *provider.Broker) func() bool {
		return func() bool {
			now = now.Add(provider.BrokerReuse)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, err := br.Token(ctx, clusterKey, now)
			return err == nil
		}
	}
	require.Eventually(t, asks(b), 10*time.Second, 50*time.Millisecond, "the new root, read from the CA file at the new connection")
	for range 3 {
		assert.False(t, asks(stale)(), "a gateway whose CA file still holds the old root refuses the new certificate")
	}

	// A CA file caught half written keeps the root last read.
	require.NoError(t, os.WriteFile(caFile, []byte("-----BEGIN CERT"), 0o600))
	srv.Drop()
	require.Eventually(t, asks(b), 10*time.Second, 50*time.Millisecond, "the root last read")
}

func TestBroker_RefusesWhenTheBrokerIsDown(t *testing.T) {
	b, err := provider.NewBroker("unix://"+filepath.Join(t.TempDir(), "absent.sock"), "", "", discard)
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = b.Token(ctx, clusterKey, time.Now())
	assert.ErrorContains(t, err, "could not be reached (Unavailable)")
}

func TestBroker_RefusesAnAnswerThatIsNotOfItsForm(t *testing.T) {
	tests := []struct {
		name   string
		change func(*tokenv1.IssueTokenResponse)
	}{
		{"no token", func(a *tokenv1.IssueTokenResponse) { a.AccessToken = "" }},
		{"a token with a line break", func(a *tokenv1.IssueTokenResponse) { a.AccessToken = "a\nb" }},
		{"no expiry", func(a *tokenv1.IssueTokenResponse) { a.ExpiresAt = nil }},
		{"no host", func(a *tokenv1.IssueTokenResponse) { a.Hosts = nil }},
		{"a host that is no destination", func(a *tokenv1.IssueTokenResponse) { a.Hosts = []string{"10.0.0.1"} }},
		{"no header", func(a *tokenv1.IssueTokenResponse) { a.Header = nil }},
		{"a header with a space", func(a *tokenv1.IssueTokenResponse) { a.Header.Name = "X Token" }},
		{"the Host header", func(a *tokenv1.IssueTokenResponse) { a.Header.Name = "host" }},
		{"a scheme with a space", func(a *tokenv1.IssueTokenResponse) { a.Header.Scheme = "Bearer x" }},
		{"a token type of neither Bearer nor DPoP", func(a *tokenv1.IssueTokenResponse) { a.TokenType = "MAC" }},
		{"a User-Agent comment with a parenthesis", func(a *tokenv1.IssueTokenResponse) { a.UserAgentComment = "bot) (x" }},
		{"a User-Agent comment with a backslash", func(a *tokenv1.IssueTokenResponse) { a.UserAgentComment = `bot\)` }},
		{"a User-Agent comment with a line break", func(a *tokenv1.IssueTokenResponse) { a.UserAgentComment = "bot\r\nX-Evil: 1" }},
		{"a User-Agent comment not of ASCII", func(a *tokenv1.IssueTokenResponse) { a.UserAgentComment = "bot é" }},
		{"a User-Agent comment that ends in a space", func(a *tokenv1.IssueTokenResponse) { a.UserAgentComment = "bot " }},
		{"a User-Agent comment that is too long", func(a *tokenv1.IssueTokenResponse) {
			a.UserAgentComment = strings.Repeat("b", provider.MaxUserAgentComment+1)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
				a := brokertest.Default(n)
				tt.change(a)
				return a, nil
			}}
			_, err := brokers(t, s, "")["unix"].Token(t.Context(), clusterKey, time.Now())
			var e *provider.Error
			require.ErrorAs(t, err, &e)
			assert.NotContains(t, e.Reason, brokertest.Marker)
		})
	}
}

func TestBroker_ForgetsTheKeysATableNoLongerHolds(t *testing.T) {
	s := &brokertest.Server{}
	b := brokers(t, s, "")["unix"]
	now := time.Now()
	_, err := b.Token(t.Context(), clusterKey, now)
	require.NoError(t, err)
	b.Forget(func(core.BrokerKey) bool { return true })
	_, err = b.Token(t.Context(), clusterKey, now)
	require.NoError(t, err)
	assert.Len(t, s.Requests(), 1, "a key kept keeps its token")
	b.Forget(func(core.BrokerKey) bool { return false })
	_, err = b.Token(t.Context(), clusterKey, now)
	require.NoError(t, err)
	assert.Len(t, s.Requests(), 2, "a key dropped asks again")
}

func TestNewBroker_TakesAUnixSocketOrAHostAndPortAndRefusesTheRest(t *testing.T) {
	for _, bad := range []string{"", "/run/broker.sock", "unix://host/run/broker.sock", "unix:relative.sock", "dns:///broker", "dns:///broker:0",
		"dns://8.8.8.8/broker:443", "https://broker:443", "dns:///:443"} {
		_, err := provider.NewBroker(bad, "", "", discard)
		assert.Error(t, err, bad)
	}
	_, err := provider.NewBroker("unix:///run/broker.sock", "", "/ca.pem", discard)
	assert.ErrorContains(t, err, "no CA file")
	_, err = provider.NewBroker("dns:///broker.garam.svc:8443", "", filepath.Join(t.TempDir(), "absent.pem"), discard)
	assert.ErrorContains(t, err, "CA file")
	b, err := provider.NewBroker("dns:///broker.garam.svc:8443", "/var/run/secrets/tokens/broker", "", discard)
	require.NoError(t, err)
	require.NoError(t, b.Close())
}

// discard drops what the code under test logs.
var discard = slog.New(slog.DiscardHandler)
