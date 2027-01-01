package core_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/core"
)

// refusal is an issuer's error whose reason the workspace may read.
type refusal struct{ reason string }

func (r *refusal) Error() string   { return r.reason }
func (r *refusal) Refused() string { return r.reason }

// tokens stands in for the token issuers: it answers token or err, and records what it was asked.
type tokens struct {
	token string
	err   error
	asked []core.Binding
	at    []time.Time
	kept  []core.SecretRef
	refs  []core.SecretRef
}

func (t *tokens) Token(_ context.Context, b core.Binding, now time.Time) (string, error) {
	t.asked, t.at = append(t.asked, b), append(t.at, now)
	return t.token, t.err
}

func (t *tokens) Forget(keep func(core.SecretRef) bool) {
	for _, r := range t.refs {
		if keep(r) {
			t.kept = append(t.kept, r)
		}
	}
}

// broker stands in for the token broker.
type broker struct {
	issued core.Issued
	err    error
	asked  []core.BrokerKey
	keys   []core.BrokerKey
	kept   []core.BrokerKey
}

func (b *broker) Token(_ context.Context, key core.BrokerKey, _ time.Time) (core.Issued, error) {
	b.asked = append(b.asked, key)
	return b.issued, b.err
}

func (b *broker) Forget(keep func(core.BrokerKey) bool) {
	for _, k := range b.keys {
		if keep(k) {
			b.kept = append(b.kept, k)
		}
	}
}

var (
	tokenTime = time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	gateTime  = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	gh        = core.SecretRef{Caller: "alice", Name: "github"}
	ws        = core.Workspace{ID: "ws1", Principal: "p", Sandbox: core.Sandbox{Namespace: "n", Name: "s", UID: "u"},
		Destinations: []core.Destination{destination("api.github.com")}}
)

func secrets(t *tokens, b *broker) *core.Secrets {
	if b == nil {
		return core.NewSecrets(t, nil, func() time.Time { return tokenTime })
	}
	return core.NewSecrets(t, b, func() time.Time { return tokenTime })
}

func TestSecrets_PutInAFixedValueAndLacksAnEmptyOne(t *testing.T) {
	s := secrets(&tokens{}, nil)
	p, no := s.PutIn(context.Background(), ws, core.Binding{Secret: gh, Value: "v1"}, "api.github.com", 443, gateTime)
	require.Nil(t, no)
	assert.Equal(t, core.PutIn{Value: "v1"}, p)

	_, no = s.PutIn(context.Background(), ws, core.Binding{Secret: gh, Lacks: "the seal does not open"}, "api.github.com", 443, gateTime)
	require.NotNil(t, no)
	assert.Equal(t, core.Lacked, no.Problem)
	assert.Equal(t, "the gateway lacks the value of the secret alice/github, which the request needs: the seal does not open", no.Reason)
}

func TestSecrets_AskTheIssuersAtTheirClockAndHideAnErrorThatIsNoRefusal(t *testing.T) {
	tk := &tokens{token: "t1"}
	s := secrets(tk, nil)
	b := core.Binding{Secret: gh, Value: "key", GitHubApp: &core.GitHubApp{AppID: 1, InstallationID: 2}}
	p, no := s.PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
	require.Nil(t, no)
	assert.Equal(t, core.PutIn{Value: "t1"}, p)
	assert.Equal(t, []time.Time{tokenTime}, tk.at, "the issuers are asked at their own clock")

	tk.err = &refusal{"the provider refused"}
	_, no = s.PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
	require.NotNil(t, no)
	assert.Equal(t, core.Unobtained, no.Problem)
	assert.Equal(t, "the gateway could not obtain a token for alice/github: the provider refused", no.Reason)

	tk.err = errors.New("a text that may hold a token")
	_, no = s.PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
	require.NotNil(t, no)
	assert.Equal(t, "the gateway could not obtain a token for alice/github: the provider failed", no.Reason)
}

func TestSecrets_PutInABrokerTokenOnlyWhereTheBrokerAndTheWorkspaceAllow(t *testing.T) {
	b := core.Binding{Secret: gh, Connection: "github"}
	_, no := secrets(&tokens{}, nil).PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
	require.NotNil(t, no)
	assert.Equal(t, core.Lacked, no.Problem, "no broker to ask")

	br := &broker{issued: core.Issued{Token: "bt", Hosts: []core.Destination{destination("*.github.com")}, Header: "Authorization", Scheme: "Bearer"}}
	s := secrets(&tokens{}, br)
	p, no := s.PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
	require.Nil(t, no)
	assert.Equal(t, core.PutIn{Value: "Bearer bt", Header: "Authorization"}, p)
	assert.Equal(t, []core.BrokerKey{{Workspace: "ws1", Sandbox: ws.Sandbox, Principal: "p", Connection: "github"}}, br.asked)

	online := ws
	online.Internet = true
	for _, w := range []core.Workspace{ws, online} {
		_, no = s.PutIn(context.Background(), w, b, "uploads.github.com", 443, gateTime)
		require.NotNil(t, no)
		assert.Equal(t, core.NotForHost, no.Problem, "the broker allows the host and the workspace's hosts do not, on the internet or not: %v", w.Internet)
	}

	br.issued.Hosts = []core.Destination{destination("other.example.com")}
	_, no = s.PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
	require.NotNil(t, no)
	assert.Equal(t, core.NotForHost, no.Problem, "the workspace allows the host and the broker does not")

	br.err = &refusal{"the token broker answered PermissionDenied"}
	_, no = s.PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
	require.NotNil(t, no)
	assert.Equal(t, core.Unobtained, no.Problem)
	assert.Equal(t, "the gateway could not obtain a token for alice/github: the token broker answered PermissionDenied", no.Reason)
}

func TestSecrets_ForgetWhatTheRulesNoLongerBind(t *testing.T) {
	other := core.SecretRef{Caller: "bob", Name: "drive"}
	tk := &tokens{refs: []core.SecretRef{gh, other}}
	bound := core.BrokerKey{Workspace: "ws1", Sandbox: ws.Sandbox, Principal: "p", Connection: "github"}
	br := &broker{keys: []core.BrokerKey{bound, {Workspace: "ws1", Connection: "github"}}}
	w := ws
	w.Bindings = []core.Binding{{Secret: gh, Connection: "github"}}
	r := core.NewRules(netip.Addr{}, nil, nil)
	r.Add(w, netip.MustParseAddr("10.88.0.2"))
	secrets(tk, br).Forget(r)
	assert.Equal(t, []core.SecretRef{gh}, tk.kept, "a secret no workspace binds is forgotten")
	assert.Equal(t, []core.BrokerKey{bound}, br.kept, "a key whose Sandbox or principal the rules no longer give is forgotten")
}

func TestSecrets_PutInASecretWithAHeaderAfterItsScheme(t *testing.T) {
	s := secrets(&tokens{token: "t0ken"}, nil)
	bearer := &core.Header{Name: "Authorization", Scheme: "Bearer"}
	for what, b := range map[string]core.Binding{
		"a fixed value":    {Secret: gh, Value: "t0ken", Header: bearer},
		"an obtained one":  {Secret: gh, Value: "key", Header: bearer, GitHubApp: &core.GitHubApp{AppID: 1, InstallationID: 2}},
		"of an OAuth kind": {Secret: gh, Value: "refresh", Header: bearer, OAuth: &core.OAuthRefresh{}},
	} {
		p, no := s.PutIn(context.Background(), ws, b, "api.github.com", 443, gateTime)
		require.Nil(t, no, what)
		assert.Equal(t, core.PutIn{Value: "Bearer t0ken", Header: "Authorization"}, p, what)
	}
	p, no := s.PutIn(context.Background(), ws, core.Binding{Secret: gh, Value: "v1", Header: &core.Header{Name: "X-Api-Key"}}, "api.github.com", 443, gateTime)
	require.Nil(t, no)
	assert.Equal(t, core.PutIn{Value: "v1", Header: "X-Api-Key"}, p, "with no scheme the value alone")
}
