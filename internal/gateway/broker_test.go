package gateway_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/provider/brokertest"
	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// brokerTable is table(hosts...) whose workspace, the Sandbox team-a/bot-1 with the principal
// bot:alice, binds GH_TOKEN to a broker secret of the connection github for secretHosts.
func brokerTable(secretHosts []string, hosts ...string) egressapi.Table {
	t := table(hosts...)
	t.Workspaces[0].Sandbox = &egressapi.Sandbox{Namespace: "team-a", Name: "bot-1", UID: "uid-1"}
	t.Workspaces[0].Principal = "bot:alice"
	t.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "GH_TOKEN", Secret: github}}
	t.Secrets = []egressapi.Secret{{SecretRef: github, Hosts: secretHosts, Provider: egressapi.ProviderBroker, Connection: "github"}}
	return t
}

// brokerFixture is a fixture whose gateway asks s, at a Unix socket or over TLS as tcp says, for
// a broker secret's token, and whose table is brokerTable, reaching api.github.com through an echo
// destination over TLS the gateway trusts. When the test ends, no log line may hold a token.
func brokerFixture(t *testing.T, s *brokertest.Server, tcp bool, secretHosts []string, hosts ...string) (*fixture, *atomic.Int32) {
	target, ca := brokertest.ServeUnix(t, s), ""
	if tcp {
		target, ca = brokertest.ServeTLS(t, s)
	}
	b, err := provider.NewBroker(target, "", ca, discard)
	require.NoError(t, err)
	return brokerFixtureOf(t, b, secretHosts, hosts...)
}

// brokerFixtureOf is brokerFixture whose gateway asks b.
func brokerFixtureOf(t *testing.T, b *provider.Broker, secretHosts []string, hosts ...string) (*fixture, *atomic.Int32) {
	return brokerFixtureWith(t, b, nil, secretHosts, hosts...)
}

// brokerFixtureWith is brokerFixtureOf whose gateway's Config each of with changes.
func brokerFixtureWith(t *testing.T, b *provider.Broker, with []func(*gateway.Config), secretHosts []string, hosts ...string) (*fixture, *atomic.Int32) {
	t.Cleanup(func() { _ = b.Close() })
	f := newFixtureIn(t, t.TempDir(), append(with, func(c *gateway.Config) { c.Broker = b })...)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	f.names["uploads.github.com"] = []netip.Addr{publicAddr}
	hits := f.serveEchoTLS(is, "api.github.com")
	require.NoError(t, f.gw.SetTable(brokerTable(secretHosts, hosts...)))
	t.Cleanup(func() {
		for i, l := range strings.Split(f.log.String(), "\n") {
			assert.NotContains(t, l, brokertest.Marker, "log line %d holds a token", i)
		}
	})
	return f, hits
}

func TestGateway_PutsInTheTokenTheBrokerIssuesInItsHeader(t *testing.T) {
	for name, tcp := range map[string]bool{"unix": false, "tcp": true} {
		t.Run(name, func(t *testing.T) {
			s := &brokertest.Server{}
			f, hits := brokerFixture(t, s, tcp, []string{"api.github.com"}, "api.github.com")
			cl := f.client()

			status, got, answer := do(t, cl, newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "token GH_TOKEN"))
			require.Equal(t, http.StatusOK, status, answer)
			assert.Equal(t, "Bearer "+brokertest.Marker+"1", got.Header.Get("Authorization"), "the header the broker names, with its scheme")
			assert.EqualValues(t, 1, hits.Load())
			assert.Equal(t, []any{"alice/github"}, f.waitLine("egress request")["secrets"])

			reqs := s.Requests()
			require.Len(t, reqs, 1)
			assert.Equal(t, "github", reqs[0].GetConnection())
			assert.Equal(t, "bot:alice", reqs[0].GetPrincipal())
			assert.Equal(t, "uid-1", reqs[0].GetWorkspace().GetSandbox().GetUid())

			status, _, _ = do(t, cl, newRequest(t, http.MethodGet, "https://api.github.com/x", ""))
			require.Equal(t, http.StatusOK, status)
			assert.Len(t, s.Requests(), 1, "a request that carries no placeholder asks the broker nothing")
		})
	}
}

func TestGateway_AsksTheBrokerAgainAfterFiveMinutesOrTheExpiry(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	cl := f.client()
	start := time.Now()
	f.mu.Lock()
	f.now = start
	f.mu.Unlock()
	get := func() string {
		status, got, answer := do(t, cl, newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		require.Equal(t, http.StatusOK, status, answer)
		return got.Header.Get("Authorization")
	}
	assert.Equal(t, "Bearer "+brokertest.Marker+"1", get())
	assert.Equal(t, "Bearer "+brokertest.Marker+"1", get(), "reused")
	f.mu.Lock()
	f.now = start.Add(provider.BrokerReuse)
	f.mu.Unlock()
	assert.Equal(t, "Bearer "+brokertest.Marker+"2", get(), "asked again after five minutes")
	assert.Len(t, s.Requests(), 2)
}

func TestGateway_PutsTheTokenInOnlyWhereBothTheBrokerAndTheWorkspaceAllow(t *testing.T) {
	t.Run("outside the broker's hosts", func(t *testing.T) {
		s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
			a := brokertest.Default(n)
			a.Hosts = []string{"uploads.github.com"}
			return a, nil
		}}
		f, hits := brokerFixture(t, s, false, []string{"*.github.com"}, "api.github.com")
		status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		assert.Equal(t, http.StatusForbidden, status)
		assert.Contains(t, answer, "is not for the request's host")
		assert.Zero(t, hits.Load(), "the request is not sent, with the token or without it")
	})
	t.Run("outside the workspace's hosts", func(t *testing.T) {
		s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
			a := brokertest.Default(n)
			a.Hosts = []string{"*.github.com"}
			return a, nil
		}}
		f, hits := brokerFixture(t, s, false, []string{"*.github.com"}, "api.github.com")
		resp, err := f.client().Do(newRequest(t, http.MethodGet, "https://uploads.github.com/x", "", "Authorization", "GH_TOKEN"))
		if err == nil {
			_ = resp.Body.Close()
			assert.NotEqual(t, http.StatusOK, resp.StatusCode)
		}
		assert.Zero(t, hits.Load())
		assert.Empty(t, s.Requests(), "a host the workspace may not reach is refused before the broker is asked")
	})
	t.Run("a placeholder outside the broker's header", func(t *testing.T) {
		s := &brokertest.Server{}
		f, hits := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
		status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "X-Token", "GH_TOKEN"))
		assert.Equal(t, http.StatusForbidden, status)
		assert.Contains(t, answer, "outside the header Authorization")
		assert.Zero(t, hits.Load())
	})
}

func TestGateway_RefusesTheRequestWhenTheBrokerRefusesOrIsUnavailable(t *testing.T) {
	for _, code := range []codes.Code{codes.PermissionDenied, codes.NotFound, codes.FailedPrecondition, codes.Unavailable} {
		t.Run(code.String(), func(t *testing.T) {
			s := &brokertest.Server{Answer: func(int, *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
				return nil, status.Error(code, "refused")
			}}
			f, hits := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
			st, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
			assert.Equal(t, http.StatusBadGateway, st)
			assert.Contains(t, answer, "the gateway could not obtain a token for alice/github: ")
			assert.Contains(t, answer, "("+code.String()+")")
			assert.Zero(t, hits.Load(), "the request is never sent without the token")
			var refused map[string]any
			for _, l := range f.log.lines(t) {
				if l["msg"] == "egress refused" {
					refused = l
				}
			}
			require.NotNil(t, refused, "the refusal is logged with its reason")
			assert.Contains(t, refused["reason"], code.String())
		})
	}
	t.Run("a gateway with no broker", func(t *testing.T) {
		f, hits := secretFixture(t, []string{"api.github.com"}, secret{})
		require.NoError(t, f.gw.SetTable(brokerTable([]string{"api.github.com"}, "api.github.com")))
		st, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		assert.Equal(t, http.StatusServiceUnavailable, st)
		assert.Contains(t, answer, "has no token broker")
		assert.Zero(t, hits.Load())
	})
}

func TestGateway_ShowsNoBrokersTokenOnItsControlAPI(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, answer)
	f.waitLine("egress request")

	h := f.gw.ControlHandler()
	for _, path := range []string{egressapi.HealthPath, egressapi.KeysPath, egressapi.RecordsPath + "?after=0", egressapi.AuthorityPath(workspaceID)} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusOK, w.Code, path)
		b, err := io.ReadAll(w.Body)
		require.NoError(t, err)
		assert.NotContains(t, string(b), brokertest.Marker, path)
	}
}

// discard drops what the code under test logs.
var discard = slog.New(slog.DiscardHandler)

// socketBrokerFixture is a fixture whose gateway asks s, at a Unix socket, for a broker secret's
// token, with a table of the socket workspaces a and b, as two desktop bots are, each reaching
// api.github.com and binding GH_TOKEN to the one broker secret of the connection github.
// Its gateway keeps its state in state, its broker client takes opts and each of with changes its
// Config.
func socketBrokerFixture(t *testing.T, s *brokertest.Server, state string, opts []provider.BrokerOption, with ...func(*gateway.Config)) (f *fixture, a, b egressapi.Workspace) {
	bk, err := provider.NewBroker(brokertest.ServeUnix(t, s), "", "", discard, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bk.Close() })
	f = newFixtureIn(t, state, append(with, func(c *gateway.Config) { c.Broker = bk })...)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	f.serveEchoTLS(is, "api.github.com")
	dir := socketDir(t)
	a, b = socketWorkspace(dir, wsA, "api.github.com"), socketWorkspace(dir, wsB, "api.github.com")
	a.Bindings = []egressapi.Binding{{Placeholder: "GH_TOKEN", Secret: github}}
	b.Bindings = a.Bindings
	tbl := socketTable(a, b)
	tbl.Secrets = []egressapi.Secret{{SecretRef: github, Hosts: []string{"api.github.com"}, Provider: egressapi.ProviderBroker, Connection: "github"}}
	require.NoError(t, f.gw.SetTable(tbl))
	return f, a, b
}

func TestGateway_NamesEachSocketWorkspaceToTheBrokerByItsOwnID(t *testing.T) {
	s := &brokertest.Server{}
	_, a, b := socketBrokerFixture(t, s, t.TempDir(), nil)
	for _, w := range []egressapi.Workspace{a, b} {
		status, _, answer := do(t, proxyOn(w.Socket), newRequest(t, http.MethodGet, "http://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		require.Equal(t, http.StatusOK, status, "%s: %s", w.ID, answer)
	}
	reqs := s.Requests()
	require.Len(t, reqs, 2, "the two bots share no token")
	assert.Equal(t, wsA, reqs[0].GetWorkspace().GetId())
	assert.Equal(t, wsB, reqs[1].GetWorkspace().GetId())
	assert.Nil(t, reqs[0].GetWorkspace().GetSandbox(), "a workspace on a PC names no Sandbox")
	assert.Empty(t, reqs[0].GetPrincipal())
}

func TestGateway_NamesTheSocketsWorkspaceWhateverTheRequestSays(t *testing.T) {
	s := &brokertest.Server{}
	_, a, b := socketBrokerFixture(t, s, t.TempDir(), nil)
	req := newRequest(t, http.MethodGet, "http://api.github.com/x", "", "Authorization", "GH_TOKEN",
		"X-Workspace", wsA, "X-Sluice-Workspace", wsA, "Forwarded", "for=\"unix:"+a.Socket+"\"")
	status, _, answer := do(t, proxyOn(b.Socket), req)
	require.Equal(t, http.StatusOK, status, answer)
	reqs := s.Requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, wsB, reqs[0].GetWorkspace().GetId(), "the ID of the socket's own workspace, not the one the request names")
}

func TestGateway_RefusesATableWhoseTwoBrokerWorkspacesShareASocket(t *testing.T) {
	s := &brokertest.Server{}
	f, a, b := socketBrokerFixture(t, s, t.TempDir(), nil)
	shared := b
	shared.Socket = a.Socket
	tbl := socketTable(a, shared)
	tbl.Secrets = []egressapi.Secret{{SecretRef: github, Hosts: []string{"api.github.com"}, Provider: egressapi.ProviderBroker, Connection: "github"}}
	require.ErrorIs(t, f.gw.SetTable(tbl), gateway.ErrInvalid)

	tbl.Workspaces[1] = b
	require.NoError(t, f.gw.SetTable(tbl), "control: the same table with b on its own sockets")
}

func TestGateway_StillNamesAClusterWorkspacesSandboxAndPrincipalWithItsID(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, answer)
	reqs := s.Requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, workspaceID, reqs[0].GetWorkspace().GetId())
	assert.Equal(t, "bot:alice", reqs[0].GetPrincipal())
	sb := reqs[0].GetWorkspace().GetSandbox()
	assert.Equal(t, []string{"team-a", "bot-1", "uid-1"}, []string{sb.GetNamespace(), sb.GetName(), sb.GetUid()})
}

// containerTable is brokerTable whose workspace is a container of a Pod and no Sandbox.
func containerTable() egressapi.Table {
	t := brokerTable([]string{"api.github.com"}, "api.github.com")
	t.Workspaces[0].Sandbox, t.Workspaces[0].Principal = nil, ""
	t.Workspaces[0].Container = &egressapi.Container{PodUID: "pod-uid-1", Name: "brain", Namespace: "team-a", Pod: "body-1"}
	return t
}

func TestGateway_NamesTheTablesContainerWhateverTheRequestSays(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	require.NoError(t, f.gw.SetTable(containerTable()))
	req := newRequest(t, http.MethodGet, "https://api.github.com/x?podUID=other&container=hands", "", "Authorization", "GH_TOKEN",
		"X-Pod-Uid", "other", "X-Container", "hands", "X-Sluice-Container", "hands")
	status, _, answer := do(t, f.client(), req)
	require.Equal(t, http.StatusOK, status, answer)
	reqs := s.Requests()
	require.Len(t, reqs, 1)
	c := reqs[0].GetWorkspace().GetContainer()
	assert.Equal(t, []string{"pod-uid-1", "brain", "team-a", "body-1"}, []string{c.GetPodUid(), c.GetName(), c.GetNamespace(), c.GetPod()})
	assert.Equal(t, workspaceID, reqs[0].GetWorkspace().GetId())
	assert.Nil(t, reqs[0].GetWorkspace().GetSandbox())
	assert.Empty(t, reqs[0].GetPrincipal())
}

func TestGateway_AsksAgainForAContainerOfAnotherPod(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	tbl := containerTable()
	for i, uid := range []string{"pod-uid-1", "pod-uid-1", "pod-uid-2"} {
		tbl.Workspaces[0].Container.PodUID = uid
		require.NoError(t, f.gw.SetTable(tbl))
		status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		require.Equal(t, http.StatusOK, status, "request %d: %s", i, answer)
	}
	reqs := s.Requests()
	require.Len(t, reqs, 2, "the same table keeps the token, and another Pod's uid does not")
	assert.Equal(t, "pod-uid-2", reqs[1].GetWorkspace().GetContainer().GetPodUid())
}

func TestGateway_RefusesATableWhoseWorkspaceIsASandboxAndAContainer(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	tbl := containerTable()
	tbl.Workspaces[0].Sandbox = &egressapi.Sandbox{Namespace: "team-a", Name: "bot-1", UID: "uid-1"}
	require.ErrorIs(t, f.gw.SetTable(tbl), gateway.ErrInvalid)

	status, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
	require.Equal(t, http.StatusOK, status, answer)
	assert.Nil(t, s.Requests()[0].GetWorkspace().GetContainer(), "the table before stays")

	tbl.Workspaces[0].Sandbox = nil
	require.NoError(t, f.gw.SetTable(tbl), "control: the same table without the Sandbox")
}

// A broker from before the container field reads no more of a request than its Sandbox.
func TestGateway_RefusesAContainersRequestThatABrokerThatNeedsASandboxRefuses(t *testing.T) {
	s := &brokertest.Server{Answer: func(n int, req *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
		if req.GetWorkspace().GetSandbox() == nil {
			return nil, status.Error(codes.PermissionDenied, "no sandbox")
		}
		return brokertest.Default(n), nil
	}}
	f, hits := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	request := func() int {
		code, _, _ := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
		return code
	}
	require.Equal(t, http.StatusOK, request(), "control: a Sandbox's request is served")
	require.NoError(t, f.gw.SetTable(containerTable()))
	assert.Equal(t, http.StatusBadGateway, request())
	assert.EqualValues(t, 1, hits.Load(), "the refused request is not sent")
}

// userAgentTable is brokerTable for api.github.com whose workspace also binds OTHER to a fixed
// secret for the same host.
func userAgentTable() egressapi.Table {
	t := brokerTable([]string{"api.github.com"}, "api.github.com")
	other := egressapi.SecretRef{Caller: "alice", Name: "other"}
	t.Workspaces[0].Bindings = append(t.Workspaces[0].Bindings, egressapi.Binding{Placeholder: "OTHER", Secret: other})
	t.Secrets = append(t.Secrets, secret{Value: marker + "other"}.seal(other, "api.github.com"))
	return t
}

func TestGateway_AppendsTheBrokersUserAgentCommentOnlyWhereItPutsTheTokenIn(t *testing.T) {
	const comment = "bot/b1; owner/alice"
	s := &brokertest.Server{Answer: func(n int, _ *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
		a := brokertest.Default(n)
		a.UserAgentComment = comment
		return a, nil
	}}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	require.NoError(t, f.gw.SetTable(userAgentTable()))
	userAgent := func(header ...string) string {
		req := newRequest(t, http.MethodGet, "https://api.github.com/x", "", header...)
		if req.Header.Get("User-Agent") == "" {
			req.Header["User-Agent"] = []string{""} // the client then sends none
		}
		status, got, answer := do(t, f.client(), req)
		require.Equal(t, http.StatusOK, status, answer)
		_, sent := got.Header["User-Agent"]
		return fmt.Sprintf("%s %v", got.Header.Get("User-Agent"), sent)
	}

	assert.Equal(t, "curl/8.5 ("+comment+") true", userAgent("Authorization", "GH_TOKEN", "User-Agent", "curl/8.5"))
	assert.Equal(t, "("+comment+") true", userAgent("Authorization", "GH_TOKEN"), "a request with none gets the comment alone")
	assert.Equal(t, "curl/8.5 true", userAgent("User-Agent", "curl/8.5"), "the same host with no placeholder")
	assert.Equal(t, "curl/8.5 true", userAgent("X-Other", "OTHER", "User-Agent", "curl/8.5"), "another secret's request")
	assert.Equal(t, " false", userAgent("X-Other", "OTHER"), "another secret's request with none still has none")
}

func TestGateway_ChangesNoUserAgentForAnAnswerWithNoComment(t *testing.T) {
	s := &brokertest.Server{}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	status, got, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN", "User-Agent", "curl/8.5"))
	require.Equal(t, http.StatusOK, status, answer)
	assert.Equal(t, "Bearer "+brokertest.Marker+"1", got.Header.Get("Authorization"), "control: the token was put in")
	assert.Equal(t, "curl/8.5", got.Header.Get("User-Agent"))
}

func TestGateway_RefusesTheRequestWhenTheBrokerDoesNotTrustTheDevicesCertificate(t *testing.T) {
	for name, trusted := range map[string]bool{"a broker of another trust domain": false, "control: the gateway's trust domain": true} {
		t.Run(name, func(t *testing.T) {
			s, domain := &brokertest.Server{}, brokertest.NewTrustDomain(t)
			brokers := brokertest.NewTrustDomain(t)
			if trusted {
				brokers = domain
			}
			srv := brokertest.ServeRotatingMTLS(t, s, brokers.Pool())
			dir := t.TempDir()
			caFile, certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "svid.pem"), filepath.Join(dir, "key.pem")
			require.NoError(t, os.WriteFile(caFile, srv.Root, 0o600))
			domain.WriteSVID(t, "spiffe://garam.example/cluster/a/sluice", certFile, keyFile)
			b, err := provider.NewBroker(srv.Target, "", caFile, discard, provider.WithClientCert(certFile, keyFile))
			require.NoError(t, err)
			f, hits := brokerFixtureOf(t, b, []string{"api.github.com"}, "api.github.com")

			st, _, answer := do(t, f.client(), newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "GH_TOKEN"))
			if trusted {
				require.Equal(t, http.StatusOK, st, answer)
				assert.EqualValues(t, 1, hits.Load())
				return
			}
			assert.Equal(t, http.StatusBadGateway, st)
			assert.Contains(t, answer, "could not be reached (Unavailable)")
			assert.Zero(t, hits.Load(), "the request is never sent without the token")
		})
	}
}

func TestGateway_EndsNoRequestAlreadySentWhenTheBrokerDiscardsItsToken(t *testing.T) {
	s := &brokertest.Server{}
	words, answers := make(chan struct{}), make(chan uint64, 1)
	s.Discards = func(stream tokenv1.TokenBroker_DiscardTokensServer) error {
		if err := stream.SendHeader(nil); err != nil {
			return err
		}
		<-words
		if err := stream.Send(&tokenv1.DiscardTokensResponse{Number: 7, Workspace: &tokenv1.Workspace{Id: workspaceID}}); err != nil {
			return err
		}
		a, err := stream.Recv()
		if err != nil {
			return err
		}
		answers <- a.GetNumber()
		<-stream.Context().Done()
		return nil
	}
	f, _ := brokerFixture(t, s, false, []string{"api.github.com"}, "api.github.com")
	arrived, release := make(chan string, 1), make(chan struct{})
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.serveTLSWith(is, "api.github.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- r.Header.Get("Authorization")
		<-release
		_, _ = io.WriteString(w, "done")
	}))
	cl := f.client()

	answered := make(chan int, 1)
	go func() {
		res, err := cl.Do(newRequest(t, http.MethodGet, "https://api.github.com/x", "", "Authorization", "token GH_TOKEN"))
		if !assert.NoError(t, err) {
			answered <- 0
			return
		}
		_ = res.Body.Close()
		answered <- res.StatusCode
	}()
	assert.Equal(t, "Bearer "+brokertest.Marker+"1", <-arrived)
	close(words)
	assert.EqualValues(t, 7, <-answers)
	close(release)
	assert.Equal(t, http.StatusOK, <-answered)
}
