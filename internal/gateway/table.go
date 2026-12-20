package gateway

import (
	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
)

// This file is the policy source's adapter (docs/architecture/structure.md §Ports): it translates
// the control API's table, once egressapi has checked it and the gateway has opened its secrets,
// into the inside's rules, and the inside's usage back into the control API's records.

// rulesOf returns the inside's rules of t, whose checked and opened rules are r: each workspace of
// t is looked up in r by its source address or its proxy socket, as r holds it.
func rulesOf(t egressapi.Table, r egressapi.Rules) core.Rules {
	out := core.NewRules(r.Listen(), r.Forbidden())
	for _, w := range t.Workspaces {
		a, ok := r.Lookup(w.Source)
		if w.Socket != "" {
			a, ok = r.LookupSocket(w.Socket)
		}
		if ok {
			out.Add(coreWorkspace(a), w.Source)
		}
	}
	return out
}

// coreWorkspace returns the inside's workspace of a.
func coreWorkspace(a egressapi.Allowed) core.Workspace {
	return core.Workspace{
		ID:           a.ID,
		Socket:       a.Socket,
		LLMSocket:    a.LLMSocket,
		Sandbox:      core.Sandbox{Namespace: a.Sandbox.Namespace, Name: a.Sandbox.Name, UID: a.Sandbox.UID},
		Principal:    a.Principal,
		Destinations: destinationsOf(a.Destinations),
		Intercepted:  destinationsOf(a.Intercepted),
		Bindings:     bindingsOf(a.Bindings),
		LLM:          bindingsOf(a.LLM),
	}
}

// bindingsOf returns the inside's bindings of bs, nil for none.
func bindingsOf(bs []egressapi.Bound) []core.Binding {
	if bs == nil {
		return nil
	}
	out := make([]core.Binding, len(bs))
	for i, b := range bs {
		out[i] = bindingOf(b)
	}
	return out
}

// bindingOf returns the inside's binding of b.
func bindingOf(b egressapi.Bound) core.Binding {
	out := core.Binding{
		Placeholder: b.Placeholder,
		Secret:      coreRef(b.Secret),
		Hosts:       destinationsOf(b.Hosts),
		PathPrefix:  b.PathPrefix,
		Value:       core.Value(b.Value),
		Lacks:       b.Lacks,
		Body:        b.Body,
		Query:       b.Query,
		Connection:  b.Connection,
	}
	if a := b.GitHubApp; a != nil {
		out.GitHubApp = &core.GitHubApp{AppID: a.AppID, InstallationID: a.InstallationID, API: a.API}
	}
	if o := b.OAuth; o != nil {
		out.OAuth = &core.OAuthRefresh{TokenURL: o.TokenURL, ClientID: o.ClientID, ClientAuth: o.ClientAuth,
			ClientSecret: core.Value(o.ClientSecret), Scope: o.Scope}
	}
	if l := b.LLM; l != nil {
		out.LLM = &core.LLM{Provider: l.Provider, AllowedModels: l.AllowedModels,
			Limits: core.Limits{RequestsPerMinute: l.Limits.RequestsPerMinute, TokensPerDay: l.Limits.TokensPerDay}}
	}
	return out
}

// destinationsOf returns the inside's destinations of ds, nil for none.
func destinationsOf(ds []egressapi.Destination) []core.Destination {
	if ds == nil {
		return nil
	}
	out := make([]core.Destination, len(ds))
	for i, d := range ds {
		out[i] = core.NewDestination(d.Name(), d.Wildcard(), d.Port())
	}
	return out
}

// coreRef returns the inside's name of the secret r names.
func coreRef(r egressapi.SecretRef) core.SecretRef {
	return core.SecretRef{Caller: r.Caller, Name: r.Name}
}

// refOf returns the control API's name of the secret r names.
func refOf(r core.SecretRef) egressapi.SecretRef {
	return egressapi.SecretRef{Caller: r.Caller, Name: r.Name}
}

// useOf returns u as the records and the metrics name it.
func useOf(u core.Use) use { return use{workspace: u.Workspace, secret: refOf(u.Secret)} }

// usagesOf returns the control API's records of the inside's usage us.
func usagesOf(us []core.Usage) []egressapi.LLMUsage {
	if us == nil {
		return nil
	}
	out := make([]egressapi.LLMUsage, len(us))
	for i, u := range us {
		out[i] = egressapi.LLMUsage{Workspace: u.Workspace, Secret: refOf(u.Secret), Model: u.Model, Minute: u.Minute,
			Requests: u.Requests, InputTokens: u.InputTokens, OutputTokens: u.OutputTokens, Refused: u.Refused}
	}
	return out
}

// limitOf returns the control API's name of the limit l.
func limitOf(l core.Limit) string {
	switch l {
	case core.LimitRequestsPerMinute:
		return egressapi.LimitRequestsPerMinute
	case core.LimitTokensPerDay:
		return egressapi.LimitTokensPerDay
	}
	return string(l)
}
