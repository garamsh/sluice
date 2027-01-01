package gateway

import (
	"net/netip"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
)

// This file is the policy source's adapter (docs/architecture/structure.md §Ports): it translates
// the control API's table, once egressapi has checked it and the gateway has opened its secrets,
// into the inside's rules, and the inside's records back into the control API's.

// rulesOf returns the inside's rules of t, whose checked and opened rules are r: each workspace of
// t is looked up in r by its source address or its proxy socket, as r holds it.
func rulesOf(t egressapi.Table, r egressapi.Rules) core.Rules {
	out := core.NewRules(r.Listen(), r.WorkspacePrefixes(), r.Forbidden()).WithHostServices(r.HostServices())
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
		Container:    core.Container{PodUID: a.Container.PodUID, Name: a.Container.Name, Namespace: a.Container.Namespace, Pod: a.Container.Pod},
		Principal:    a.Principal,
		Destinations: destinationsOf(a.Destinations),
		Internal:     destinationsOf(a.Internal),

		InternalAddresses: internalAddressesOf(a.InternalAddresses),

		Internet:    a.Internet,
		Intercepted: destinationsOf(a.Intercepted),
		Bindings:    bindingsOf(a.Bindings),
		LLM:         bindingsOf(a.LLM),
	}
}

// internalAddressesOf returns the inside's addresses of set, by destination.
func internalAddressesOf(set map[egressapi.Destination][]netip.Prefix) map[core.Destination]core.Addresses {
	out := make(map[core.Destination]core.Addresses, len(set))
	for d, ps := range set {
		out[destinationOf(d)] = core.NewAddresses(ps)
	}
	return out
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
	if h := b.Header; h != nil {
		out.Header = &core.Header{Name: h.Name, Scheme: h.Scheme}
	}
	if p := b.Paused; p != nil {
		out.Paused = &core.Pause{Reason: p.Reason, Until: p.Until}
	}
	if a := b.GitHubApp; a != nil {
		out.GitHubApp = &core.GitHubApp{AppID: a.AppID, InstallationID: a.InstallationID, API: a.API}
	}
	if o := b.OAuth; o != nil {
		out.OAuth = &core.OAuthRefresh{TokenURL: o.TokenURL, ClientID: o.ClientID, ClientAuth: o.ClientAuth,
			ClientSecret: core.Value(o.ClientSecret), Scope: o.Scope}
	}
	if l := b.LLM; l != nil {
		out.LLM = &core.LLM{Provider: l.Provider, BasePath: l.BasePath, KeyHeader: l.KeyHeader, AllowedModels: l.AllowedModels,
			DeniesRemoteTools: l.RemoteTools == egressapi.RemoteToolsDeny}
		if b.Addresses != nil {
			out.LLM.Addresses = core.NewAddresses(b.Addresses)
		}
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
		out[i] = destinationOf(d)
	}
	return out
}

// destinationOf returns the inside's destination of d.
func destinationOf(d egressapi.Destination) core.Destination {
	if d.Addr().IsValid() {
		return core.NewAddressDestination(d.Addr(), d.Port())
	}
	return core.NewDestination(d.Name(), d.Wildcard(), d.Port())
}

// coreRef returns the inside's name of the secret r names.
func coreRef(r egressapi.SecretRef) core.SecretRef {
	return core.SecretRef{Caller: r.Caller, Name: r.Name}
}

// refOf returns the control API's name of the secret r names.
func refOf(r core.SecretRef) egressapi.SecretRef {
	return egressapi.SecretRef{Caller: r.Caller, Name: r.Name}
}

// recordsOf returns the control API's records of what the inside's ledger answered, nil records
// for nil.
func recordsOf(rs core.Records) egressapi.Records {
	out := egressapi.Records{Epoch: rs.Epoch}
	if rs.Records == nil {
		return out
	}
	out.Records = make([]egressapi.Record, len(rs.Records))
	for i, r := range rs.Records {
		out.Records[i] = recordOf(r)
	}
	return out
}

// recordOf returns the control API's record of the inside's record r.
func recordOf(r core.Record) egressapi.Record {
	out := egressapi.Record{Seq: r.Seq}
	if u := r.SecretUse; u != nil {
		out.SecretUse = &egressapi.SecretUse{Workspace: u.Workspace, Secret: refOf(u.Secret), Host: u.Host, Minute: u.Minute, Count: u.Count}
	}
	if f := r.SealFailure; f != nil {
		out.SealFailure = &egressapi.SealFailure{Workspace: f.Workspace, Secret: refOf(f.Secret), Reason: f.Reason, At: f.At}
	}
	if u := r.LLMUsage; u != nil {
		out.LLMUsage = &egressapi.LLMUsage{Workspace: u.Workspace, Secret: refOf(u.Secret), Model: u.Model, Minute: u.Minute,
			Requests: u.Requests, InputTokens: u.InputTokens, OutputTokens: u.OutputTokens, Refused: u.Refused, UnreadRequests: u.UnreadRequests}
	}
	if a := r.RefusedAddress; a != nil {
		out.RefusedAddress = &egressapi.RefusedAddress{Workspace: a.Workspace, Host: a.Host, Port: a.Port, Address: a.Address, At: a.At}
		if a.Secret != (core.SecretRef{}) {
			ref := refOf(a.Secret)
			out.RefusedAddress.Secret = &ref
		}
	}
	return out
}
