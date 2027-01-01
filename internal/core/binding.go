package core

import (
	"net/url"
	"slices"
	"strings"
	"time"
)

// SecretRef names a secret: the caller that owns it and its name among that caller's secrets
// (mvmd ADR 0081 item 6).
type SecretRef struct {
	Caller string
	Name   string
}

// String returns the secret's name as caller/name, which is what a record holds of it.
func (r SecretRef) String() string { return r.Caller + "/" + r.Name }

// Value is a secret's value. It prints as <set>, never as itself, so a value that reaches a log
// line or an error by mistake shows only that it is there (mvmd ADR 0081 item 8).
type Value string

// String returns "<set>", or "" for the empty value, which is a value the gateway lacks.
func (v Value) String() string {
	if v == "" {
		return ""
	}
	return "<set>"
}

// GoString is String, for %#v.
func (v Value) GoString() string { return v.String() }

// Binding is one placeholder a workspace binds, with what the gateway puts in for it: the secret's
// name, its destinations, path prefix and header, its value and its two opt-ins. Value is empty, with
// Lacks saying why, for a value the gateway cannot open or that does not check, and for a secret
// whose provider issues what is put in.
type Binding struct {
	Placeholder string
	Secret      SecretRef
	// Paused is the binding's pause, nil for none; an LLM secret's binding alone has one.
	Paused *Pause
	Hosts  []Destination
	// PathPrefix is the secret's path prefix, and empty for every path.
	PathPrefix string
	// Header is the one header the secret is put in, and nil for a secret that names none.
	Header *Header
	Value  Value
	Lacks  string
	Body   bool
	Query  bool
	// GitHubApp is the App a GitHub App secret obtains its tokens for, its API given, and nil for
	// any other.
	GitHubApp *GitHubApp
	// OAuth is the client of an OAuth refresh secret, and nil for any other.
	OAuth *OAuthRefresh
	// LLM is what an LLM secret allows, and nil for any other.
	LLM *LLM
	// Connection is the app connection of a broker secret, and empty for any other: the gateway
	// asks the token broker for its token, and Value stays empty.
	Connection string
}

// Header is the header a secret is put in and the scheme before its value, empty for none.
type Header struct {
	Name   string
	Scheme string
}

// Pause is why a binding's key is not to be used, and until when: always, for a zero Until.
type Pause struct {
	Reason string
	Until  time.Time
}

// PausedAt returns b's pause, and whether it holds at now.
func (b Binding) PausedAt(now time.Time) (Pause, bool) {
	if p := b.Paused; p != nil && (p.Until.IsZero() || now.Before(p.Until)) {
		return *p, true
	}
	return Pause{}, false
}

// GitHubApp is the App and the installation a GitHub App secret obtains tokens for, and the base
// URL of the GitHub API that issues them.
type GitHubApp struct {
	AppID          int64
	InstallationID int64
	API            string
}

// OAuthRefresh is what an OAuth refresh secret obtains an access token with (RFC 6749 §6): the
// token endpoint, the client's ID, how the client authenticates, the client's secret, opened, for
// a client that authenticates by one, and the scope to ask for.
type OAuthRefresh struct {
	TokenURL     string
	ClientID     string
	ClientAuth   string
	ClientSecret Value
	Scope        string
}

// LLM is an LLM secret's model API, and the models a request may name. BasePath is the path on the secret's host below which the model API is,
// and KeyHeader the header the key goes in, each empty when the secret states none.
// DeniesRemoteTools refuses a request that asks the model API to run something itself.
type LLM struct {
	Provider      string
	BasePath      string
	KeyHeader     string
	AllowedModels []string

	DeniesRemoteTools bool

	// Addresses are the addresses set for the secret's host.
	Addresses Addresses
}

// Allows reports whether model is one l allows.
func (l *LLM) Allows(model string) bool { return slices.Contains(l.AllowedModels, model) }

// HoldsPath reports whether path, a request's path as the host gets it, is l's base path or below
// it once made clean, as Binding.AllowsPath makes it: always for one with no base path.
func (l *LLM) HoldsPath(path string) bool { return l.BasePath == "" || under(path, l.BasePath) }

// Allows reports whether one of b's secret's destinations matches host and port.
func (b Binding) Allows(host string, port uint16) bool {
	for _, d := range b.Hosts {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

// AllowsPath reports whether b's secret may be put in a request whose path, as the request
// target sends it up to its query, is path: always for a secret with no path prefix, and
// otherwise when path, made clean, is its prefix or below it. path is made clean by decoding its
// percent-encoding once and resolving its "." and ".." segments, and a path that a destination
// could read as another one is held by no prefix: one with an encoded "/" or "\", a "\", a "%"
// or a control character after decoding, an empty segment ("//"), a dot segment with a parameter
// ("..;"), or a ".." above the root. A prefix that ends in "/" holds the paths that begin with it;
// one that does not, itself and the paths below it, so "/repos/a" holds "/repos/a/b" and not
// "/repos/ab" (sluice ADR 0002).
func (b Binding) AllowsPath(path string) bool {
	return b.PathPrefix == "" || under(path, b.PathPrefix)
}

// under reports whether path, made clean, is the prefix pre or below it, as AllowsPath has it.
func under(path, pre string) bool {
	p, ok := cleanPath(path)
	if !ok {
		return false
	}
	return p == pre || strings.HasPrefix(p, pre) && (strings.HasSuffix(pre, "/") || p[len(pre)] == '/')
}

// cleanPath returns path, a request's path as it is sent, made clean as AllowsPath has it, or
// false for a path a destination could read as another one.
func cleanPath(path string) (string, bool) {
	if !strings.HasPrefix(path, "/") {
		return "", false
	}
	if l := strings.ToLower(path); strings.Contains(l, "%2f") || strings.Contains(l, "%5c") {
		return "", false
	}
	dec, err := url.PathUnescape(path)
	if err != nil || strings.ContainsFunc(dec, func(c rune) bool { return c < ' ' || c == 0x7f || c == '%' || c == '\\' }) {
		return "", false
	}
	segs := strings.Split(dec[1:], "/")
	out := make([]string, 0, len(segs))
	dir := false
	for i, seg := range segs {
		last := i == len(segs)-1
		if base, _, param := strings.Cut(seg, ";"); param && (base == "." || base == "..") {
			return "", false
		}
		switch seg {
		case "":
			if !last {
				return "", false
			}
			dir = true
		case ".":
			dir = last
		case "..":
			if len(out) == 0 {
				return "", false
			}
			out, dir = out[:len(out)-1], last
		default:
			out, dir = append(out, seg), false
		}
	}
	p := "/" + strings.Join(out, "/")
	if dir && len(out) > 0 {
		p += "/"
	}
	return p, true
}
