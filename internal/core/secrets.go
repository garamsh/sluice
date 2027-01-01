package core

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Tokens is the port of the issuers of a short-lived token put in for a binding: a GitHub App's
// installation token, or an OAuth refresh's access token, obtained with the binding's value (mvmd
// ADR 0083 item 4). Forget drops what it holds for each secret keep does not hold.
type Tokens interface {
	Token(ctx context.Context, b Binding, now time.Time) (string, error)
	Forget(keep func(SecretRef) bool)
}

// Broker is the port of the caller's token broker, which issues a broker binding's token for a
// workspace (sluice ADR 0008). Forget drops the tokens of each key keep does not hold, and the
// proof keys made for them (sluice ADR 0013).
type Broker interface {
	Token(ctx context.Context, key BrokerKey, now time.Time) (Issued, error)
	Forget(keep func(BrokerKey) bool)
}

// Refusal is an issuer's error whose reason the workspace may read: it names no key, JWT or token.
// Any other error of an issuer is reported without its text.
type Refusal interface {
	error
	Refused() string
}

// BrokerKey is whom the token broker issues a token for: the workspace, by its id and the Sandbox,
// container and principal the table gives it, and the app connection. A token is kept per key, so a
// table that gives a workspace another of these never reuses the other's token.
type BrokerKey struct {
	Workspace  string
	Sandbox    Sandbox
	Container  Container
	Principal  string
	Connection string
}

// KeyOf returns whom b's token is for in w.
func KeyOf(w Workspace, b Binding) BrokerKey {
	return BrokerKey{Workspace: w.ID, Sandbox: w.Sandbox, Container: w.Container, Principal: w.Principal, Connection: b.Connection}
}

// Issued is what the token broker answered: the token, the destinations it may go to, the header
// it goes in, canonical, and the scheme before it, empty for none. Proof proves the key the broker
// bound the token to, and is nil for a token bound to none. UserAgent is the comment each request
// the token goes in carries in its User-Agent, empty for none.
type Issued struct {
	Token     string
	Hosts     []Destination
	Header    string
	Scheme    string
	Proof     Prover
	UserAgent string
}

// Prover signs, with the proof key a broker's token is bound to, a proof of possession of that key
// for one request the token goes in: its method, its URI with no query or fragment, and the nonce
// its destination asked for, empty for none, at now (sluice ADR 0014).
type Prover interface {
	Prove(method, uri, nonce string, now time.Time) (string, error)
}

// Allows reports whether one of the answer's destinations matches host and port.
func (i Issued) Allows(host string, port uint16) bool {
	return slices.ContainsFunc(i.Hosts, func(d Destination) bool { return d.Matches(host, port) })
}

// HeaderValue returns the value of the header the token goes in: the scheme, a space and the
// token, or the token alone.
func (i Issued) HeaderValue() string { return schemed(i.Scheme, i.Token) }

// schemed returns scheme, a space and value, or value alone with no scheme.
func schemed(scheme, value string) string {
	if scheme == "" {
		return value
	}
	return scheme + " " + value
}

// PutIn is what is put in for a binding: Value in place of each occurrence of its placeholder, or,
// when Header is set, Value as the whole of that header, which must hold the placeholder, and for a
// binding that names a header must be nothing but its scheme and the placeholder. Proof,
// when set, signs the proof the request carries beside a token bound to a key, and UserAgent, when
// set, is the comment appended to the request's User-Agent.
type PutIn struct {
	Value     string
	Header    string
	Proof     Prover
	UserAgent string
}

// Problem is why nothing can be put in for a binding.
type Problem int

// The problems of a binding.
const (
	// Lacked is a binding whose value the gateway lacks (mvmd ADR 0081 item 9), as a seal that does
	// not open (mvmd ADR 0104 item 6), or a broker binding with no token broker to ask.
	Lacked Problem = iota + 1
	// Unobtained is a binding whose token its issuer did not give.
	Unobtained
	// NotForHost is a broker binding whose token the broker issued for other destinations than the
	// request's.
	NotForHost
)

// NotPutIn says why nothing is put in for a binding: its problem and the reason the workspace
// reads, which names the secret and never its value, a key, a JWT or a token.
type NotPutIn struct {
	Problem Problem
	Reason  string
}

// Secrets decides what is put in for a binding, asking the issuers through their ports.
type Secrets struct {
	tokens Tokens
	broker Broker
	// tokenNow is the clock the token issuers are asked at, which a GitHub App's JWT is checked
	// against at GitHub.
	tokenNow func() time.Time
}

// NewSecrets returns Secrets that ask tokens for a token at tokenNow's time, and broker for a
// broker binding's token; a nil broker is none, and a binding that needs one is lacked.
func NewSecrets(tokens Tokens, broker Broker, tokenNow func() time.Time) *Secrets {
	return &Secrets{tokens: tokens, broker: broker, tokenNow: tokenNow}
}

// PutIn returns what is put in for b, which w binds, in a request to host and port at now: its
// value for a fixed secret, a token obtained with it for a secret whose provider issues one, either
// as the value of the header b names when it names one (sluice ADR 0036), and for a broker secret the token the token broker issues, in the header it names, only when both
// the broker's answer and w's destinations allow host and port (sluice ADR 0008, mvmd ADR 0174
// items 3 to 5).
func (s *Secrets) PutIn(ctx context.Context, w Workspace, b Binding, host string, port uint16, now time.Time) (PutIn, *NotPutIn) {
	if b.Connection != "" {
		return s.brokerToken(ctx, w, b, host, port, now)
	}
	if b.Value == "" {
		return PutIn{}, &NotPutIn{Lacked, "the gateway lacks the value of the secret " + b.Secret.String() + ", which the request needs: " + b.Lacks}
	}
	value := string(b.Value)
	if b.GitHubApp != nil || b.OAuth != nil {
		token, err := s.tokens.Token(ctx, b, s.tokenNow())
		if err != nil {
			return PutIn{}, &NotPutIn{Unobtained, "the gateway could not obtain a token for " + b.Secret.String() + ": " + reasonOf(err, "the provider failed")}
		}
		value = token
	}
	if h := b.Header; h != nil {
		return PutIn{Value: schemed(h.Scheme, value), Header: h.Name}, nil
	}
	return PutIn{Value: value}, nil
}

// brokerToken returns the token the token broker issues for b's connection and w, as the value of
// the header the broker names.
func (s *Secrets) brokerToken(ctx context.Context, w Workspace, b Binding, host string, port uint16, now time.Time) (PutIn, *NotPutIn) {
	if s.broker == nil {
		return PutIn{}, &NotPutIn{Lacked, "the gateway has no token broker, which the secret " + b.Secret.String() + " needs"}
	}
	issued, err := s.broker.Token(ctx, KeyOf(w, b), now)
	if err != nil {
		return PutIn{}, &NotPutIn{Unobtained, "the gateway could not obtain a token for " + b.Secret.String() + ": " + reasonOf(err, "the token broker failed")}
	}
	if !issued.Allows(host, port) || !w.Names(host, port) {
		return PutIn{}, &NotPutIn{NotForHost, "the token broker's token for " + b.Secret.String() + " is not for the request's host"}
	}
	return PutIn{Value: issued.HeaderValue(), Header: issued.Header, Proof: issued.Proof, UserAgent: issued.UserAgent}, nil
}

// reasonOf returns the reason of an issuer's Refusal, and otherwise, since an error's text may
// carry what the workspace may not read, unknown.
func reasonOf(err error, unknown string) string {
	if r, ok := errors.AsType[Refusal](err); ok {
		return r.Refused()
	}
	return unknown
}

// Forget drops the tokens the issuers and the broker hold for every secret, workspace, Sandbox,
// container, principal and connection rules no longer bind (sluice ADR 0008).
func (s *Secrets) Forget(rules Rules) {
	if s.broker != nil {
		s.broker.Forget(func(key BrokerKey) bool {
			for w := range rules.All() {
				for _, b := range w.Bindings {
					if b.Connection != "" && KeyOf(w, b) == key {
						return true
					}
				}
			}
			return false
		})
	}
	s.tokens.Forget(func(ref SecretRef) bool {
		for w := range rules.All() {
			for _, b := range w.Bindings {
				if b.Secret == ref {
					return true
				}
			}
		}
		return false
	})
}
