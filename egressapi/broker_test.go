package egressapi_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// brokerTable is validTable whose bound secret is a broker secret of the connection github and
// whose first workspace names its Sandbox and principal.
func brokerTable() egressapi.Table {
	t := validTable()
	t.Secrets[0].Provider, t.Secrets[0].Connection = egressapi.ProviderBroker, "github"
	t.Workspaces[0].Sandbox = &egressapi.Sandbox{Namespace: "team-a", Name: "bot-1.sandbox", UID: "6f1c-42"}
	t.Workspaces[0].Principal = "bot:alice/1"
	t.Workspaces[0].Hosts = append(t.Workspaces[0].Hosts, "api.github.com")
	return t
}

func TestTable_CheckTakesABrokerSecretWithNoValueAndAWorkspacesSandbox(t *testing.T) {
	r, err := brokerTable().Check()
	require.NoError(t, err)
	r = r.Open(func(egressapi.Secret) ([]byte, []byte, error) {
		t.Fatal("a broker secret has nothing to open")
		return nil, nil, nil
	})
	a, ok := r.Lookup(validTable().Workspaces[0].Source)
	require.True(t, ok)
	assert.Equal(t, egressapi.Sandbox{Namespace: "team-a", Name: "bot-1.sandbox", UID: "6f1c-42"}, a.Sandbox)
	assert.Equal(t, "bot:alice/1", a.Principal)
	require.Len(t, a.Bindings, 1)
	b := a.Bindings[0]
	assert.Equal(t, "github", b.Connection)
	assert.Empty(t, b.Lacks, "a broker secret holds no value and lacks none")
	assert.Empty(t, b.Value)
	assert.True(t, a.Intercepts("api.github.com", 443), "its hosts are intercepted as any bound secret's")

	other, ok := r.Lookup(validTable().Workspaces[1].Source)
	require.True(t, ok)
	assert.Zero(t, other.Sandbox, "a workspace that names none, as on a PC, has none")
	assert.Empty(t, other.Principal)
}

func TestTable_CheckRefusesABrokerSecretOrAWorkspaceIdentityThatIsNotOfItsForm(t *testing.T) {
	tests := []struct {
		name   string
		change func(*egressapi.Table)
	}{
		{"a broker secret with a sealed value", func(t *egressapi.Table) { t.Secrets[0].Sealed, t.Secrets[0].KeyID = sealedForm, keyID }},
		{"a broker secret with a keyId", func(t *egressapi.Table) { t.Secrets[0].KeyID = keyID }},
		{"a broker secret that names no connection", func(t *egressapi.Table) { t.Secrets[0].Connection = "" }},
		{"a connection with a space", func(t *egressapi.Table) { t.Secrets[0].Connection = "git hub" }},
		{"a connection above MaxConnection", func(t *egressapi.Table) {
			t.Secrets[0].Connection = strings.Repeat("c", egressapi.MaxConnection+1)
		}},
		{"a broker secret put in a body", func(t *egressapi.Table) { t.Secrets[0].Body = true }},
		{"a broker secret put in a query", func(t *egressapi.Table) { t.Secrets[0].Query = true }},
		{"a broker secret that names a githubApp", func(t *egressapi.Table) {
			t.Secrets[0].GitHubApp = &egressapi.GitHubApp{AppID: 1, InstallationID: 2}
		}},
		{"a broker secret that names an oauthRefresh", func(t *egressapi.Table) { t.Secrets[0].OAuth = &egressapi.OAuthRefresh{} }},
		{"a fixed secret that names a connection", func(t *egressapi.Table) { t.Secrets[0].Provider = egressapi.ProviderFixed }},
		{"a sandbox whose namespace is no label", func(t *egressapi.Table) { t.Workspaces[0].Sandbox.Namespace = "Team_A" }},
		{"a sandbox whose name is no subdomain", func(t *egressapi.Table) { t.Workspaces[0].Sandbox.Name = "bot..1" }},
		{"a sandbox with no uid", func(t *egressapi.Table) { t.Workspaces[0].Sandbox.UID = "" }},
		{"a sandbox uid with a space", func(t *egressapi.Table) { t.Workspaces[0].Sandbox.UID = "6f1c 42" }},
		{"a principal with no sandbox", func(t *egressapi.Table) { t.Workspaces[0].Sandbox = nil }},
		{"a principal with a line break", func(t *egressapi.Table) { t.Workspaces[0].Principal = "bot\nalice" }},
		{"a principal above MaxPrincipal", func(t *egressapi.Table) {
			t.Workspaces[0].Principal = strings.Repeat("p", egressapi.MaxPrincipal+1)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := brokerTable().Check()
			require.NoError(t, err, "control: the table before the change checks")
			table := brokerTable()
			tt.change(&table)
			_, err = table.Check()
			assert.Error(t, err)
		})
	}
}
