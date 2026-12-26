package egressapi_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

func TestTable_CheckTakesAPauseForAnLLMBindingAndCarriesItToTheRules(t *testing.T) {
	claude := egressapi.SecretRef{Caller: "orch", Name: "claude"}
	paused := func(p egressapi.Pause, provider string) egressapi.Table {
		t := validTable()
		s := egressapi.Secret{SecretRef: claude, Hosts: []string{"api.anthropic.com"}, Sealed: sealedForm, KeyID: keyID}
		if provider == egressapi.ProviderLLM {
			s.Provider, s.LLM = provider, &egressapi.LLM{Provider: egressapi.LLMAnthropic, AllowedModels: []string{"m-a"}}
		}
		t.Secrets = []egressapi.Secret{s}
		t.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "LLM_TOKEN", Secret: claude, Paused: &p}}
		return t
	}
	p := egressapi.Pause{Reason: "예산 초과: " + strings.Repeat("x", egressapi.MaxPauseReason-15), Until: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)}
	require.Len(t, p.Reason, egressapi.MaxPauseReason)
	table := paused(p, egressapi.ProviderLLM)
	rules, err := table.Check()
	require.NoError(t, err)
	a, ok := rules.Lookup(table.Workspaces[0].Source)
	require.True(t, ok)
	b, ok := a.LLMBinding("claude")
	require.True(t, ok)
	assert.Equal(t, &p, b.Paused)

	_, err = paused(egressapi.Pause{Reason: "r"}, "").Check()
	assert.ErrorContains(t, err, "paused is for the binding of an llm secret alone")
	for name, reason := range map[string]string{
		"empty": "", "too long": p.Reason + "x", "a line feed": "a\nb", "a carriage return": "a\rb", "a tab": "a\tb", "a NUL": "a\x00b",
		"a delete": "a\x7fb", "a next line": "a\u0085b", "a line separator": "a\u2028b", "a right-to-left override": "a\u202eb", "not UTF-8": "a\xffb",
	} {
		_, err := paused(egressapi.Pause{Reason: reason}, egressapi.ProviderLLM).Check()
		assert.ErrorContains(t, err, "the pause's reason", name)
	}
}
