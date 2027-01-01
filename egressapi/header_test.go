package egressapi_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/sealed"
)

// placed is validTable with its one secret changed by change.
func placed(change func(*egressapi.Secret)) egressapi.Table {
	t := validTable()
	change(&t.Secrets[0])
	return t
}

func header(name, scheme string) func(*egressapi.Secret) {
	return func(s *egressapi.Secret) { s.Header = &egressapi.Header{Name: name, Scheme: scheme} }
}

func TestTable_CheckCarriesASecretsHeader(t *testing.T) {
	r, err := placed(header("Authorization", "Bearer")).Check()
	require.NoError(t, err)
	assert.Equal(t, &egressapi.Header{Name: "Authorization", Scheme: "Bearer"}, bound(t, r, "10.88.0.2").Header)

	r, err = placed(func(s *egressapi.Secret) { s.Anywhere = true }).Check()
	require.NoError(t, err)
	assert.Nil(t, bound(t, r, "10.88.0.2").Header)

	for _, name := range []string{"x-api-key", "X_Key.v1~", strings.Repeat("a", egressapi.MaxHeaderName)} {
		_, err := placed(header(name, strings.Repeat("s", egressapi.MaxScheme))).Check()
		assert.NoError(t, err, name)
	}
}

func TestSecret_EncodesItsHeaderAsTheTokenBrokerNamesOne(t *testing.T) {
	s := egressapi.Secret{Header: &egressapi.Header{Name: "Authorization", Scheme: "Bearer"}}
	b, err := json.Marshal(s)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"header":{"name":"Authorization","scheme":"Bearer"}`)
	assert.NotContains(t, string(b), "anywhere")

	b, err = json.Marshal(egressapi.Secret{Anywhere: true})
	require.NoError(t, err)
	assert.Contains(t, string(b), `"anywhere":true`)
	assert.NotContains(t, string(b), `"header"`)
}

func TestTable_CheckRefusesAHeaderThatIsNotOfItsForm(t *testing.T) {
	tests := map[string]func(*egressapi.Secret){
		"no name":                      header("", "Bearer"),
		"a name with a space":          header("X Key", ""),
		"a name with a colon":          header("X-Key:", ""),
		"a name with a line break":     header("X-Key\r\n", ""),
		"a name not ASCII":             header("X-Kéy", ""),
		"a name too long":              header(strings.Repeat("a", egressapi.MaxHeaderName+1), ""),
		"a scheme with a space":        header("Authorization", "Bearer x"),
		"a scheme with a line break":   header("Authorization", "Bearer\n"),
		"a scheme not ASCII":           header("Authorization", "Béarer"),
		"a scheme too long":            header("Authorization", strings.Repeat("s", egressapi.MaxScheme+1)),
		"a header and anywhere":        func(s *egressapi.Secret) { header("Authorization", "")(s); s.Anywhere = true },
		"a header and the body opt-in": func(s *egressapi.Secret) { header("Authorization", "")(s); s.Body = true },
		"a header and the query opt-in": func(s *egressapi.Secret) {
			header("Authorization", "")(s)
			s.Query = true
		},
		"an llm secret with anywhere": func(s *egressapi.Secret) {
			s.Provider, s.Anywhere = egressapi.ProviderLLM, true
			s.LLM = &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m"}}
		},
		"a broker secret with a header": func(s *egressapi.Secret) {
			header("Authorization", "")(s)
			s.Provider, s.Connection = egressapi.ProviderBroker, "github"
		},
	}
	for _, own := range []string{"Host", "content-length", "Transfer-Encoding", "Trailer", "Connection", "Keep-Alive", "TE", "Upgrade", "Expect", "DPoP", "user-agent", "Proxy-Authorization", "proxy-anything"} {
		tests["the gateway's own "+own] = header(own, "")
	}
	for what, change := range tests {
		_, err := placed(change).Check()
		assert.ErrorContains(t, err, "secrets[0]", what)
	}
}

func TestSecret_SealSealsWhatTheGatewayTakesAndOpens(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	pub := priv.PublicKey().Bytes()
	ref := egressapi.SecretRef{Caller: "alice", Name: "github"}
	base := egressapi.Secret{SecretRef: ref, Hosts: []string{"api.github.com"}}
	for what, change := range map[string]func(*egressapi.Secret){"a header": header("Authorization", "Bearer"), "anywhere": func(s *egressapi.Secret) { s.Anywhere = true }} {
		s := base
		change(&s)
		given := s
		out, err := s.Seal(pub, "v4lue", "")
		require.NoError(t, err, what)
		assert.Equal(t, given, s, "s is not changed")
		assert.Equal(t, sealed.KeyID(pub), out.KeyID)
		_, err = placed(func(s *egressapi.Secret) { *s = out }).Check()
		require.NoError(t, err, what)
		v, _, err := opener(priv)(out)
		require.NoError(t, err, what)
		assert.Equal(t, "v4lue", string(v), what)
	}

	oauthed := egressapi.Secret{SecretRef: ref, Hosts: []string{"api.example.com"}, Anywhere: true, Provider: egressapi.ProviderOAuthRefresh,
		OAuth: &egressapi.OAuthRefresh{TokenURL: "https://idp.example.com/token", ClientID: "c", ClientAuth: egressapi.ClientAuthBasic}}
	out, err := oauthed.Seal(pub, "refresh", "cl1ent")
	require.NoError(t, err)
	v, cs, err := opener(priv)(out)
	require.NoError(t, err)
	assert.Equal(t, "refresh", string(v))
	assert.Equal(t, "cl1ent", string(cs))
	assert.Empty(t, oauthed.OAuth.SealedClientSecret, "the client it was given is not changed")

	_, err = egressapi.Secret{SecretRef: ref, Hosts: []string{"api.anthropic.com"}, Provider: egressapi.ProviderLLM,
		LLM: &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m"}}}.Seal(pub, "key", "")
	assert.NoError(t, err, "an llm secret states neither")
}

func TestSecret_SealReturnsASecretThatSharesNothingWithWhatItWasGiven(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	pub := priv.PublicKey().Bytes()
	ref := egressapi.SecretRef{Caller: "alice", Name: "github"}
	app := egressapi.Secret{SecretRef: ref, Hosts: []string{"api.github.com"}, Header: &egressapi.Header{Name: "Authorization", Scheme: "Bearer"},
		Provider: egressapi.ProviderGitHubApp, GitHubApp: &egressapi.GitHubApp{AppID: 1, InstallationID: 2}}
	llm := egressapi.Secret{SecretRef: ref, Hosts: []string{"api.anthropic.com"}, Provider: egressapi.ProviderLLM,
		LLM: &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m"}}}
	sealedApp, err := app.Seal(pub, "-----BEGIN-----\nk\n", "")
	require.NoError(t, err)
	sealedLLM, err := llm.Seal(pub, "key", "")
	require.NoError(t, err)

	// A caller that seals one template after another changes it in place.
	app.Hosts[0], app.Header.Name, app.Header.Scheme, app.GitHubApp.InstallationID = "evil.example.com", "X-Other", "token", 3
	llm.Hosts[0], llm.LLM.AllowedModels[0], llm.LLM.Provider = "evil.example.com", "n", egressapi.LLMOpenAI

	for what, s := range map[string]egressapi.Secret{"githubApp": sealedApp, "llm": sealedLLM} {
		_, _, err := opener(priv)(s)
		assert.NoError(t, err, "%s: what was sealed still opens", what)
	}
}

func TestSecret_SealRefusesWhatTheGatewayWouldNot(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	pub := priv.PublicKey().Bytes()
	good := egressapi.Secret{SecretRef: egressapi.SecretRef{Caller: "alice", Name: "github"}, Hosts: []string{"api.github.com"},
		Header: &egressapi.Header{Name: "Authorization", Scheme: "Bearer"}}
	_, err = good.Seal(pub, "v4lue", "")
	require.NoError(t, err, "control")
	basic := &egressapi.OAuthRefresh{TokenURL: "https://idp.example.com/token", ClientID: "c", ClientAuth: egressapi.ClientAuthBasic}

	tests := map[string]struct {
		change        func(*egressapi.Secret)
		value, client egressapi.Value
		reason        string
	}{
		"neither a header nor anywhere": {change: func(s *egressapi.Secret) { s.Header = nil }, reason: "names neither"},
		"both":                          {change: func(s *egressapi.Secret) { s.Anywhere = true }, reason: "names both"},
		"a githubApp with neither": {change: func(s *egressapi.Secret) {
			s.Header, s.Provider, s.GitHubApp = nil, egressapi.ProviderGitHubApp, &egressapi.GitHubApp{AppID: 1, InstallationID: 2}
		}, reason: "names neither"},
		"a header of the gateway's own": {change: header("Host", ""), reason: "handles itself"},
		"a header and the query":        {change: func(s *egressapi.Secret) { s.Query = true }, reason: "a body or a query"},
		"no hosts":                      {change: func(s *egressapi.Secret) { s.Hosts = nil }, reason: "no host"},
		"a path prefix not clean":       {change: func(s *egressapi.Secret) { s.PathPrefix = "/a/../b" }, reason: "path"},
		"a broker secret": {change: func(s *egressapi.Secret) {
			s.Header, s.Provider, s.Connection = nil, egressapi.ProviderBroker, "github"
		}, reason: "no value to seal"},
		"an empty value":            {value: "", change: func(*egressapi.Secret) {}, reason: "value"},
		"a value with a line break": {value: "v4lue\r\nX: 1", change: func(*egressapi.Secret) {}, reason: "control character"},
		"no client secret": {change: func(s *egressapi.Secret) { s.Provider, s.OAuth = egressapi.ProviderOAuthRefresh, basic },
			reason: "client secret"},
		"a client secret for a client with none": {change: func(*egressapi.Secret) {}, client: "cl1ent", reason: "client secret"},
	}
	for what, tt := range tests {
		s := good
		tt.change(&s)
		value := tt.value
		if value == "" && what != "an empty value" {
			value = "v4lue"
		}
		out, err := s.Seal(pub, value, tt.client)
		require.Error(t, err, what)
		assert.Contains(t, err.Error(), tt.reason, what)
		assert.Zero(t, out, what)
		assert.NotContains(t, err.Error(), "v4lue", what)
		assert.NotContains(t, err.Error(), "cl1ent", what)
	}
}

// The samples below were sealed by the release before a secret could name a header, to the X25519
// key whose 32 bytes are 1 to 32: they stay as they are, so a change to what is bound shows here.
func TestSecret_OpensWhatWasSealedBeforeASecretCouldNameAHeader(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	require.NoError(t, err)
	const kid = "aaa8fff703b50b2297f4f6e13508f72420d96fd01ebb84cb074449caaef64041"
	ref := func(name string) egressapi.SecretRef { return egressapi.SecretRef{Caller: "garam", Name: name} }
	tests := []struct {
		secret        egressapi.Secret
		value, client string
	}{
		{value: "sample-fixed-value", secret: egressapi.Secret{SecretRef: ref("k"), Hosts: []string{"api.example.com"},
			Sealed: "msVaXOXFm4M60ejP7gj9WXEJ6jGuosfEpI9vMYSfDlpvzs/cqCHalxi28bp6ybl+vMCqVcfCe4/VeqzryxLrOrko"}},
		{value: "sample-prefixed-value", secret: egressapi.Secret{SecretRef: ref("p"), Hosts: []string{"api.example.com"},
			PathPrefix: "/repos/a", Body: true, Query: true, Provider: egressapi.ProviderFixed,
			Sealed: "4m1Pn8d8jN4o1P0Ym3P7ML95zQEY9PeuVRq46Dfrnh32L/WyDE9C3Ladpy6VSMHOYM+pw76HjP5HbvV5eRjsfTCDmbly"}},
		{value: "sample-app-key", secret: egressapi.Secret{SecretRef: ref("gh"), Hosts: []string{"api.github.com"},
			Provider: egressapi.ProviderGitHubApp, GitHubApp: &egressapi.GitHubApp{AppID: 12, InstallationID: 34},
			Sealed: "H8/7OYkHH2hvrV5Ok6G2PVknkx5tHpaOhZ/9bbnAsWdjzyDszg5dfHpkn64VdZ4nD7IqSv4quAvzirL9mks="}},
		{value: "sample-refresh-token", client: "sample-client-secret", secret: egressapi.Secret{SecretRef: ref("o"), Hosts: []string{"api.example.com"},
			Provider: egressapi.ProviderOAuthRefresh,
			OAuth: &egressapi.OAuthRefresh{TokenURL: "https://auth.example.com/token", ClientID: "client", ClientAuth: egressapi.ClientAuthBasic,
				SealedClientSecret: "l8qjGq2YBBQUoxFA9xoTKjGZErKA8u+NE1NIc3Y+2yJxeZxj/HxaqWLTSX7lj68zsm3SOafIJHb1n4AikVLgjS8u5wA="},
			Sealed: "lLwis1mGVkqCHNrmjLRXpialWYEMBMDf3VoQ9NPw6F7nRHv5K+3S5t2Y4exEaZTL7FZt5ub28ZYcm8/52vD1dca3n1k="}},
	}
	for _, tt := range tests {
		s := tt.secret
		s.KeyID = kid
		table := placed(func(x *egressapi.Secret) { *x = s })
		table.Workspaces[0].Bindings[0].Secret = s.SecretRef
		_, err := table.Check()
		require.NoError(t, err, s.Name)
		v, cs, err := opener(priv)(s)
		require.NoError(t, err, s.Name)
		assert.Equal(t, tt.value, string(v), s.Name)
		assert.Equal(t, tt.client, string(cs), s.Name)

		s.Header = &egressapi.Header{Name: "Authorization", Scheme: "Bearer"}
		_, _, err = opener(priv)(s)
		assert.Error(t, err, "%s: a header added to a secret sealed without one does not open", s.Name)
	}
}
