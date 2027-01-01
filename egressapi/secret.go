package egressapi

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/garamsh/sluice/sealed"
)

// The bounds of a secret and of a workspace's bindings, as the Machine API's: a secret names
// 1 to MaxHosts hosts.
const (
	// MaxBindings is the most placeholders a workspace binds.
	MaxBindings = 64
	// MaxPlaceholder is the longest a placeholder may be.
	MaxPlaceholder = 256
	// MaxPauseReason is the longest a pause's reason may be, in bytes.
	MaxPauseReason = 256
	// MaxValue is the longest a secret's value may be, in bytes: it goes in a header value, which
	// upstream servers commonly bound at 8 to 16 KiB for the whole header block.
	MaxValue = 8 << 10
	// MaxPathPrefix is the longest a secret's path prefix may be.
	MaxPathPrefix = 1024
	// MaxHeaderName and MaxScheme are the longest a secret's header name and scheme may be.
	MaxHeaderName = 128
	MaxScheme     = 64
)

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

// SecretRef names a secret: the caller that owns it and its name among that caller's secrets
// (mvmd ADR 0081 item 6), each a DNS label.
type SecretRef struct {
	Caller string `json:"caller"`
	Name   string `json:"name"`
}

// Secret is a secret the table's workspaces bind: its name, with its caller, the destination hosts
// it may be put in for, each as ParseDestination takes it, its value sealed to the gateway key
// KeyID names (mvmd ADR 0104), and whether it may also be put in a request's body and in its URL query,
// both off by default since an allowed host that echoes what it is sent would hand the workspace
// the value (mvmd ADR 0083 item 5). PathPrefix narrows where it is put in from its hosts to the
// requests on those hosts whose path IsPathPrefix's prefix holds, as Bound.AllowsPath decides,
// so that another path of an allowed host that echoes what it is sent cannot hand the workspace
// the value (sluice ADR 0002, mvmd ADR 0118 item 7); empty, every path of its hosts. A secret with no sealed value is one the gateway lacks: it refuses
// the requests that need it (mvmd ADR 0081 item 9), and so it does for a sealed value that does not
// open, or opens to what CheckValue refuses.
//
// Its provider says what is put in (mvmd ADR 0083 item 4): ProviderFixed, the default, puts the value in
// as it is; ProviderGitHubApp puts in an installation token of the GitHub App GitHubApp names, which
// the gateway obtains with the value, the App's private key in PEM, which it puts in nowhere;
// ProviderOAuthRefresh puts in an access token the gateway obtains with the value, a refresh token,
// from the token endpoint OAuth names; ProviderLLM's value is a model API's key, which the gateway
// puts in only at its LLM listener, for a request LLM allows (mvmd ADR 0111); ProviderBroker has
// no value and names an app connection, Connection, whose short-lived access token the gateway asks
// its caller's token broker for (sluice ADR 0008, mvmd ADR 0174).
//
// Header names the one header the secret is put in, and the scheme before it: the gateway puts the
// value in only where that header's whole value is the scheme, a space and the placeholder, and
// refuses a request that carries the placeholder anywhere else (sluice ADR 0036). Anywhere says
// the sealer chose no header. Seal asks for one of the two of a ProviderFixed, ProviderGitHubApp or
// ProviderOAuthRefresh secret; one sealed before they existed has neither, and is put in as with
// Anywhere. A ProviderLLM or ProviderBroker secret has neither.
//
// Addresses are the addresses the host of a ProviderLLM secret may be at of those that are not public,
// each an address or a prefix: any when nil, and none when empty, which JSON keeps apart as no field,
// or null, and []. No seal binds them, so they change while the value stays (sluice ADR 0028).
type Secret struct {
	SecretRef
	Hosts      []string   `json:"hosts"`
	PathPrefix string     `json:"pathPrefix,omitempty"`
	Header     *Header    `json:"header,omitempty"`
	Anywhere   bool       `json:"anywhere,omitempty"`
	Sealed     string     `json:"sealed,omitempty"`
	KeyID      string     `json:"keyId,omitempty"`
	Body       bool       `json:"body,omitempty"`
	Query      bool       `json:"query,omitempty"`
	Provider   string     `json:"provider,omitempty"`
	GitHubApp  *GitHubApp `json:"githubApp,omitempty"`
	// OAuth is the OAuth 2.0 client and token endpoint of a ProviderOAuthRefresh secret, whose
	// value is the refresh token.
	OAuth *OAuthRefresh `json:"oauthRefresh,omitempty"`
	// LLM is the model API, and the models of a ProviderLLM secret.
	LLM *LLM `json:"llm,omitempty"`
	// Connection is the name of the app connection a ProviderBroker secret asks the token broker
	// for, and empty for any other.
	Connection string `json:"connection,omitempty"`

	Addresses []string `json:"addresses,omitzero"`
}

// Header is the header a secret is put in, as the token broker's answer names one: the name,
// whose letter case says nothing, and the scheme that goes before the value with one space, empty
// for the value alone.
type Header struct {
	Name   string `json:"name"`
	Scheme string `json:"scheme,omitempty"`
}

// ownHeaders are the headers a secret may not name, each of which the gateway or the connection
// writes, changes or drops itself: those that frame the request or concern one connection, DPoP,
// which holds the proof of a broker's token, and User-Agent, which a broker's comment is appended
// to. So is every header that begins "Proxy-".
var ownHeaders = []string{"Host", "Content-Length", "Transfer-Encoding", "Trailer", "Connection", "Keep-Alive", "TE", "Upgrade", "Expect", "DPoP", "User-Agent"}

// check refuses a name that is not an HTTP field name of at most MaxHeaderName bytes or is one of
// the gateway's own, and a scheme that is not at most MaxScheme visible ASCII characters.
func (h Header) check() error {
	name := strings.ToLower(h.Name)
	switch {
	case h.Name == "" || len(h.Name) > MaxHeaderName || strings.ContainsFunc(h.Name, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c))
	}):
		return fmt.Errorf("the header's name is not an HTTP token of at most %d bytes", MaxHeaderName)
	case strings.HasPrefix(name, "proxy-") || slices.ContainsFunc(ownHeaders, func(o string) bool { return strings.EqualFold(o, name) }):
		return errors.New("the header is one the gateway or the connection handles itself")
	case len(h.Scheme) > MaxScheme || strings.ContainsFunc(h.Scheme, func(c rune) bool { return c <= ' ' || c > '~' }):
		return fmt.Errorf("the header's scheme is not at most %d visible ASCII characters", MaxScheme)
	}
	return nil
}

// checkPlace refuses a header check refuses, a header or anywhere of a ProviderLLM or
// ProviderBroker secret, both of them together, and the body or query opt-in beside a header.
func checkPlace(s Secret) error {
	switch {
	case s.Header == nil && !s.Anywhere:
		return nil
	case s.Provider == ProviderLLM || s.Provider == ProviderBroker:
		return fmt.Errorf("a %s secret names a header or anywhere", s.Provider)
	case s.Header != nil && s.Anywhere:
		return errors.New("names both a header and anywhere")
	case s.Header == nil:
		return nil
	case s.Body || s.Query:
		return errors.New("a secret with a header is put in a body or a query")
	}
	return s.Header.check()
}

// Seal returns s with value, and an oauthRefresh secret's client secret, sealed to the gateway
// key pub, its 32 bytes, and with that key's ID. It is how a new secret is sealed: it refuses a
// fixed, githubApp or oauthRefresh secret that names neither a header nor anywhere, a ProviderBroker
// secret, which has no value, and whatever the gateway would refuse of the secret in a table or
// not open: so a secret it returns is one the gateway takes. clientSecret is empty but for a client
// that authenticates by one. No error holds value or clientSecret. s is not changed, and the
// secret returned shares no Header, Hosts, GitHubApp, LLM or OAuth with it, so that a change to s
// afterwards leaves what was sealed as it was.
func (s Secret) Seal(pub []byte, value, clientSecret Value) (Secret, error) {
	switch {
	case s.Provider == ProviderBroker:
		return Secret{}, fmt.Errorf("a %s secret has no value to seal", ProviderBroker)
	case s.Provider != ProviderLLM && s.Header == nil && !s.Anywhere:
		return Secret{}, errors.New("a new secret names a header or anywhere, and this one names neither")
	}
	if err := CheckValue(s.Provider, []byte(value)); err != nil {
		return Secret{}, err
	}
	bySecret := s.OAuth != nil && (s.OAuth.ClientAuth == ClientAuthBasic || s.OAuth.ClientAuth == ClientAuthPost)
	if bySecret {
		if err := CheckClientSecret([]byte(clientSecret)); err != nil {
			return Secret{}, err
		}
	} else if clientSecret != "" {
		return Secret{}, errors.New("a client secret is given for a secret whose client does not authenticate by one")
	}
	s.Hosts = slices.Clone(s.Hosts)
	if s.Header != nil {
		h := *s.Header
		s.Header = &h
	}
	if s.GitHubApp != nil {
		a := *s.GitHubApp
		s.GitHubApp = &a
	}
	if s.LLM != nil {
		l := *s.LLM
		l.AllowedModels = slices.Clone(l.AllowedModels)
		s.LLM = &l
	}
	s.KeyID = sealed.KeyID(pub)
	seal := func(label string, v Value) (string, error) {
		info, err := s.Fields().Info(label)
		if err != nil {
			return "", err
		}
		return sealed.Seal(pub, info, []byte(v))
	}
	var err error
	if s.Sealed, err = seal(sealed.ValueLabel, value); err != nil {
		return Secret{}, err
	}
	if s.OAuth != nil {
		o := *s.OAuth
		o.ClientSecret, o.SealedClientSecret = "", ""
		if bySecret {
			if o.SealedClientSecret, err = seal(sealed.ClientSecretLabel, clientSecret); err != nil {
				return Secret{}, err
			}
		}
		s.OAuth = &o
	}
	if _, err := checkSecret(s); err != nil {
		return Secret{}, err
	}
	return s, nil
}

// The providers of a secret.
const (
	// ProviderFixed puts the secret's value in as it is. An empty provider is this one.
	ProviderFixed = "fixed"
	// ProviderGitHubApp puts in an installation token of a GitHub App.
	ProviderGitHubApp = "githubApp"
	// ProviderOAuthRefresh puts in an access token obtained with the secret's value, an OAuth 2.0
	// refresh token.
	ProviderOAuthRefresh = "oauthRefresh"
	// ProviderLLM puts the value, a model API's key, in at the LLM listener alone.
	ProviderLLM = "llm"
	// ProviderBroker puts in an access token of an app connection that the token broker issues for
	// the workspace; the secret has no value.
	ProviderBroker = "broker"
)

// MaxConnection is the longest an app connection's name may be.
const MaxConnection = 253

// The model APIs of an LLM secret.
const (
	// LLMAnthropic takes the key in x-api-key.
	LLMAnthropic = "anthropic"
	// LLMOpenAI takes it in Authorization as a bearer token.
	LLMOpenAI = "openai"
)

// The headers an LLM secret's key may go in.
const (
	// KeyHeaderXAPIKey takes the key as it is.
	KeyHeaderXAPIKey = "x-api-key"
	// KeyHeaderAuthorization takes it as a bearer token.
	KeyHeaderAuthorization = "authorization"
)

// Whether a request through an LLM secret may ask the model API to run something itself.
const (
	// RemoteToolsAllow lets it.
	RemoteToolsAllow = "allow"
	// RemoteToolsDeny refuses it: a tool the client does not run, an MCP server, a plugin or a file
	// the model API fetches carries the prompt past the workspace's own egress policy.
	RemoteToolsDeny = "deny"
)

// The bounds of an LLM secret, as the Machine API's.
const (
	// MaxAllowedModels is the most models an LLM secret allows.
	MaxAllowedModels = 64
	// MaxModel is the longest a model's name may be.
	MaxModel = 128
)

// LLM is a ProviderLLM secret's model API, LLMAnthropic or LLMOpenAI; the models a request may
// name.
//
// BasePath is the path on the secret's host below which the model API is, as IsBasePath takes it:
// a workspace's /v1/messages goes to BasePath + "/v1/messages"; empty, to /v1/messages. KeyHeader is
// the header the key goes in, KeyHeaderXAPIKey or KeyHeaderAuthorization; empty, the provider's own
// (sluice ADR 0017). RemoteTools is RemoteToolsAllow or RemoteToolsDeny; empty, RemoteToolsAllow
// (sluice ADR 0018).
type LLM struct {
	Provider      string   `json:"provider"`
	BasePath      string   `json:"basePath,omitempty"`
	KeyHeader     string   `json:"keyHeader,omitempty"`
	RemoteTools   string   `json:"remoteTools,omitempty"`
	AllowedModels []string `json:"allowedModels"`
}

// Allows reports whether model is one l allows.
func (l *LLM) Allows(model string) bool { return slices.Contains(l.AllowedModels, model) }

// IsModel reports whether m is a model's name as an LLM secret allows one: 1 to MaxModel visible
// ASCII characters with no quote or backslash.
func IsModel(m string) bool {
	return m != "" && len(m) <= MaxModel && !strings.ContainsFunc(m, func(c rune) bool { return c <= ' ' || c > '~' || c == '"' || c == '\\' })
}

// The client authentications of an OAuthRefresh (RFC 6749 §2.3.1).
const (
	// ClientAuthBasic sends the client's ID and secret in an HTTP Basic Authorization header.
	ClientAuthBasic = "client_secret_basic"
	// ClientAuthPost sends them in the request's form body.
	ClientAuthPost = "client_secret_post"
	// ClientAuthNone sends the ID alone: a public client, which has no secret.
	ClientAuthNone = "none"
)

// MaxScope is the longest an OAuthRefresh's scope may be.
const MaxScope = 1024

// OAuthRefresh is what a ProviderOAuthRefresh secret obtains an access token with (mvmd ADR 0083 item
// 4, RFC 6749 §6): the token endpoint, an https URL; the client's ID; how the client authenticates,
// one of ClientAuthBasic, ClientAuthPost and ClientAuthNone, which is stated and never assumed; the
// client's secret, sealed as a secret's value is, to the same key, for the first two and absent for
// the third; and an optional scope to ask for. ClientSecret is the client secret opened, which no
// table carries: Rules.Open sets it in the rules the gateway answers from.
type OAuthRefresh struct {
	TokenURL           string `json:"tokenUrl"`
	ClientID           string `json:"clientId"`
	ClientAuth         string `json:"clientAuth"`
	SealedClientSecret string `json:"sealedClientSecret,omitempty"`
	ClientSecret       Value  `json:"-"`
	Scope              string `json:"scope,omitempty"`
}

// DefaultGitHubAPI is the API a GitHubApp that names none obtains its tokens from.
const DefaultGitHubAPI = "https://api.github.com"

// GitHubApp is the App and the installation a ProviderGitHubApp secret obtains tokens for, and the
// base URL of the GitHub API that issues them, DefaultGitHubAPI when empty (GitHub Enterprise
// Server's is https://<host>/api/v3).
type GitHubApp struct {
	AppID          int64  `json:"appId"`
	InstallationID int64  `json:"installationId"`
	API            string `json:"api,omitempty"`
}

// Bound is one placeholder a workspace binds, with what the gateway puts in for it: the secret's
// name, its destinations and path prefix, its value and its two opt-ins. Value is empty until Rules.Open opens it,
// and stays empty, with Lacks saying why, for a value the gateway cannot open or that CheckValue
// refuses.
type Bound struct {
	Placeholder string
	Secret      SecretRef
	// Paused is the binding's pause, nil for none.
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
	// GitHubApp is the App a ProviderGitHubApp secret obtains its tokens for, its API given, and
	// nil for a fixed secret.
	GitHubApp *GitHubApp
	// OAuth is the client of a ProviderOAuthRefresh secret, and nil for any other.
	OAuth *OAuthRefresh
	// LLM is what a ProviderLLM secret allows, and nil for any other.
	LLM *LLM
	// Connection is the app connection of a ProviderBroker secret, and empty for any other: the
	// gateway asks the token broker for its token, and Value stays empty.
	Connection string
	// Addresses are the addresses set for a ProviderLLM secret's host, nil when it may be at any.
	Addresses []netip.Prefix
}

// Allows reports whether one of b's secret's destinations matches host and port.
func (b Bound) Allows(host string, port uint16) bool {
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
func (b Bound) AllowsPath(path string) bool {
	if b.PathPrefix == "" {
		return true
	}
	p, ok := cleanPath(path)
	if !ok {
		return false
	}
	pre := b.PathPrefix
	return p == pre || strings.HasPrefix(p, pre) && (strings.HasSuffix(pre, "/") || p[len(pre)] == '/')
}

// IsPathPrefix reports whether p is a path prefix a secret may name: 1 to MaxPathPrefix visible
// ASCII characters beginning with "/", with no "%", "?", "#" or "\", already as clean as
// AllowsPath makes a request's path.
func IsPathPrefix(p string) bool {
	if p == "" || len(p) > MaxPathPrefix || strings.ContainsFunc(p, func(c rune) bool { return c <= ' ' || c > '~' || strings.ContainsRune("%?#\\", c) }) {
		return false
	}
	c, ok := cleanPath(p)
	return ok && c == p
}

// IsBasePath reports whether p is a base path an LLM secret may name: a path prefix, as IsPathPrefix
// takes it, with no "/" at its end.
func IsBasePath(p string) bool { return IsPathPrefix(p) && !strings.HasSuffix(p, "/") }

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

// String returns the secret's name as caller/name, which is what a record holds of it.
func (r SecretRef) String() string { return r.Caller + "/" + r.Name }

// Binding binds a placeholder, a string the workspace sends, to a secret.
type Binding struct {
	Placeholder string    `json:"placeholder"`
	Secret      SecretRef `json:"secret"`
	// Paused says the key is not to be used for now. The binding of a ProviderLLM secret alone takes
	// it: the LLM listener answers 429 with the reason and sends nothing on (sluice ADR 0025).
	Paused *Pause `json:"paused,omitempty"`
}

// Pause is why a binding's key is not to be used, and until when. Reason is 1 to MaxPauseReason bytes
// of UTF-8, every character a printable one, so none breaks a line. A zero Until lasts while the table
// holds the pause; a pause whose Until has come holds nothing.
type Pause struct {
	Reason string    `json:"reason"`
	Until  time.Time `json:"until,omitzero"`
}

// checkSecrets returns each secret by its name, as checkSecret returns it, or refuses one
// checkSecret refuses and one named twice.
func checkSecrets(secrets []Secret) (map[SecretRef]Bound, error) {
	byRef := make(map[SecretRef]Bound, len(secrets))
	for i, s := range secrets {
		if _, named := byRef[s.SecretRef]; named {
			return nil, fmt.Errorf("secrets[%d]: %s/%s is named twice", i, s.Caller, s.Name)
		}
		b, err := checkSecret(s)
		if err != nil {
			return nil, fmt.Errorf("secrets[%d]: %w", i, err)
		}
		byRef[s.SecretRef] = b
	}
	return byRef, nil
}

// checkSecret returns s as a Bound without its placeholder and its value, or refuses a secret whose
// caller or name is not a DNS label, one whose hosts are not 1 to MaxHosts destinations, one whose
// path prefix IsPathPrefix refuses, one whose sealed value or key ID is not of their form, one
// whose provider checkProvider or whose header or anywhere checkPlace refuses, and addresses
// parseAddresses refuses or of a secret that is no ProviderLLM one.
func checkSecret(s Secret) (Bound, error) {
	switch {
	case !label.MatchString(s.Caller), !label.MatchString(s.Name):
		return Bound{}, fmt.Errorf("the caller %q or the name %q is not a DNS label", s.Caller, s.Name)
	case len(s.Hosts) == 0 || len(s.Hosts) > MaxHosts:
		return Bound{}, fmt.Errorf("names no host or more than %d", MaxHosts)
	case s.PathPrefix != "" && !IsPathPrefix(s.PathPrefix):
		return Bound{}, fmt.Errorf("the pathPrefix is not 1 to %d visible ASCII characters beginning with \"/\", in clean form, with no %%, ?, # or \\", MaxPathPrefix)
	case s.Sealed != "" && sealed.CheckForm(s.Sealed, MaxValue) != nil:
		return Bound{}, fmt.Errorf("the sealed value is not the base64 of a seal of 1 to %d bytes", MaxValue)
	case s.Sealed != "" && !sealed.IsKeyID(s.KeyID):
		return Bound{}, errors.New("the keyId is not a key's ID")
	}
	app, oauth, err := checkProvider(s)
	if err != nil {
		return Bound{}, err
	}
	llm, err := checkLLM(s)
	if err != nil {
		return Bound{}, err
	}
	if err := checkPlace(s); err != nil {
		return Bound{}, err
	}
	var header *Header
	if s.Header != nil {
		h := *s.Header
		header = &h
	}
	ds := make([]Destination, 0, len(s.Hosts))
	for j, h := range s.Hosts {
		d, err := ParseDestination(h)
		if err != nil {
			return Bound{}, fmt.Errorf("hosts[%d]: %w", j, err)
		}
		ds = append(ds, d)
	}
	var addresses []netip.Prefix
	if s.Addresses != nil {
		if s.Provider != ProviderLLM {
			return Bound{}, fmt.Errorf("addresses are for an %s secret alone", ProviderLLM)
		}
		if addresses, err = parseAddresses(s.Addresses); err != nil {
			return Bound{}, fmt.Errorf("addresses: %w", err)
		}
	}
	lacks := ""
	if s.Sealed == "" && s.Provider != ProviderBroker {
		lacks = "the table holds no value of it"
	}
	return Bound{Secret: s.SecretRef, Hosts: ds, PathPrefix: s.PathPrefix, Header: header, Lacks: lacks, Body: s.Body, Query: s.Query, GitHubApp: app, OAuth: oauth, LLM: llm, Connection: s.Connection, Addresses: addresses}, nil
}

// checkProvider returns the GitHubApp of a ProviderGitHubApp secret, its API given, the OAuthRefresh
// of a ProviderOAuthRefresh one (checkOAuth), and nil for the rest. It refuses a provider it does
// not know; a fixed secret that names a GitHubApp or an OAuthRefresh; and a GitHubApp secret that
// names no GitHubApp, an App or installation id that is not positive, or an API that is not an
// https URL with a host and no user, query or fragment. What a value holds is checked when it is
// opened (CheckValue), and a GitHubApp's key, in PEM, when it is used, so a value that does not
// check refuses the requests that need it and not the whole table. A ProviderBroker secret it
// refuses when it holds a sealed value or names no connection (checkBroker).
func checkProvider(s Secret) (*GitHubApp, *OAuthRefresh, error) {
	if s.Provider != ProviderLLM && s.LLM != nil {
		return nil, nil, fmt.Errorf("a secret whose provider is not %s names an llm", ProviderLLM)
	}
	if s.Provider != ProviderBroker && s.Connection != "" {
		return nil, nil, fmt.Errorf("a secret whose provider is not %s names a connection", ProviderBroker)
	}
	switch s.Provider {
	case "", ProviderFixed:
		if s.GitHubApp != nil || s.OAuth != nil {
			return nil, nil, fmt.Errorf("a %s secret names a githubApp or an oauthRefresh", ProviderFixed)
		}
		return nil, nil, nil
	case ProviderGitHubApp:
		if s.OAuth != nil {
			return nil, nil, fmt.Errorf("a %s secret names an oauthRefresh", ProviderGitHubApp)
		}
		if s.GitHubApp == nil {
			return nil, nil, fmt.Errorf("a %s secret names no githubApp", ProviderGitHubApp)
		}
		app := *s.GitHubApp
		if app.AppID <= 0 || app.InstallationID <= 0 {
			return nil, nil, errors.New("the githubApp's appId or installationId is not positive")
		}
		if app.API == "" {
			app.API = DefaultGitHubAPI
		}
		u, err := url.Parse(app.API)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			return nil, nil, errors.New("the githubApp's api is not an https URL with a host and no user, query or fragment")
		}
		app.API = strings.TrimSuffix(app.API, "/")
		return &app, nil, nil
	case ProviderOAuthRefresh:
		if s.GitHubApp != nil {
			return nil, nil, fmt.Errorf("a %s secret names a githubApp", ProviderOAuthRefresh)
		}
		o, err := checkOAuth(s.OAuth)
		return nil, o, err
	case ProviderLLM:
		if s.GitHubApp != nil || s.OAuth != nil {
			return nil, nil, fmt.Errorf("a %s secret names a githubApp or an oauthRefresh", ProviderLLM)
		}
		return nil, nil, nil
	case ProviderBroker:
		return nil, nil, checkBroker(s)
	}
	return nil, nil, fmt.Errorf("the provider %q is none of %s, %s, %s, %s and %s", s.Provider, ProviderFixed, ProviderGitHubApp, ProviderOAuthRefresh, ProviderLLM, ProviderBroker)
}

// checkBroker refuses a ProviderBroker secret that names a githubApp or an oauthRefresh, that holds
// a sealed value or a key ID, since the token broker issues what is put in and the table carries
// none of it, that names no connection or one that is not 1 to MaxConnection visible ASCII
// characters, or that turns on the body or the query: the broker names the header the token goes
// in, and the token goes nowhere else (sluice ADR 0008).
func checkBroker(s Secret) error {
	switch {
	case s.GitHubApp != nil || s.OAuth != nil:
		return fmt.Errorf("a %s secret names a githubApp or an oauthRefresh", ProviderBroker)
	case s.Sealed != "" || s.KeyID != "":
		return fmt.Errorf("a %s secret holds a sealed value or a keyId: the token broker issues what is put in", ProviderBroker)
	case s.Connection == "" || len(s.Connection) > MaxConnection ||
		strings.ContainsFunc(s.Connection, func(c rune) bool { return c <= ' ' || c > '~' }):
		return fmt.Errorf("a %s secret's connection is not 1 to %d visible ASCII characters", ProviderBroker, MaxConnection)
	case s.Body || s.Query:
		return fmt.Errorf("a %s secret is put in a body or a query", ProviderBroker)
	}
	return nil
}

// checkLLM returns the LLM of a ProviderLLM secret, and nil for another, or refuses one that names
// no llm, other than one host or a host led by "*.", the body or query opt-in, a model API that is
// neither of the two, a base path IsBasePath refuses, a key header or a remoteTools
// that is neither of its two, models that are not 1 to MaxAllowedModels distinct names IsModel
// takes: the Machine API's checks, stated again as checkBindings states its own.
// A path prefix, which checkBindings has already checked, it takes: the LLM listener puts the key in
// only for a path under it (sluice ADR 0002).
func checkLLM(s Secret) (*LLM, error) {
	if s.Provider != ProviderLLM {
		return nil, nil
	}
	l := s.LLM
	switch {
	case l == nil:
		return nil, fmt.Errorf("a %s secret names no llm", ProviderLLM)
	case len(s.Hosts) != 1 || strings.HasPrefix(s.Hosts[0], "*."):
		return nil, fmt.Errorf("a %s secret names other than one host with no \"*.\"", ProviderLLM)
	case s.Body || s.Query:
		return nil, fmt.Errorf("a %s secret is put in a body or a query", ProviderLLM)
	case l.Provider != LLMAnthropic && l.Provider != LLMOpenAI:
		return nil, fmt.Errorf("the llm's provider %q is neither %s nor %s", l.Provider, LLMAnthropic, LLMOpenAI)
	case l.BasePath != "" && !IsBasePath(l.BasePath):
		return nil, fmt.Errorf("the llm's basePath is not 2 to %d visible ASCII characters beginning with \"/\" and not ending with it, in clean form, with no %%, ?, # or \\", MaxPathPrefix)
	case l.KeyHeader != "" && l.KeyHeader != KeyHeaderXAPIKey && l.KeyHeader != KeyHeaderAuthorization:
		return nil, fmt.Errorf("the llm's keyHeader %q is neither %s nor %s", l.KeyHeader, KeyHeaderXAPIKey, KeyHeaderAuthorization)
	case l.RemoteTools != "" && l.RemoteTools != RemoteToolsAllow && l.RemoteTools != RemoteToolsDeny:
		return nil, fmt.Errorf("the llm's remoteTools %q is neither %s nor %s", l.RemoteTools, RemoteToolsAllow, RemoteToolsDeny)
	case len(l.AllowedModels) == 0 || len(l.AllowedModels) > MaxAllowedModels:
		return nil, fmt.Errorf("the llm allows no model or more than %d", MaxAllowedModels)
	}
	for i, m := range l.AllowedModels {
		if !IsModel(m) || slices.Contains(l.AllowedModels[:i], m) {
			return nil, fmt.Errorf("the llm's allowedModels[%d] is not a model's name, or names one twice", i)
		}
	}
	c := *l
	c.AllowedModels = slices.Clone(l.AllowedModels)
	return &c, nil
}

// checkOAuth returns the OAuthRefresh o, or refuses a secret that names none, a token endpoint that
// is not an https URL with a host and no user, query or fragment, a client ID that is not 1 to
// MaxPlaceholder visible ASCII characters, a client authentication that is none of the three, a
// sealed client secret that a client authenticating by secret lacks or a public client has, or
// that is not of a sealed value's form, and a scope that is not visible ASCII words RFC 6749 §3.3
// allows. The returned OAuthRefresh holds no ClientSecret: Rules.Open sets it.
func checkOAuth(o *OAuthRefresh) (*OAuthRefresh, error) {
	if o == nil {
		return nil, fmt.Errorf("a %s secret names no oauthRefresh", ProviderOAuthRefresh)
	}
	c := *o
	c.ClientSecret = ""
	u, err := url.Parse(c.TokenURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("the oauthRefresh's tokenUrl is not an https URL with a host and no user, query or fragment")
	}
	if c.ClientID == "" || len(c.ClientID) > MaxPlaceholder || strings.ContainsFunc(c.ClientID, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, fmt.Errorf("the oauthRefresh's clientId is not 1 to %d visible ASCII characters", MaxPlaceholder)
	}
	switch c.ClientAuth {
	case ClientAuthBasic, ClientAuthPost:
		if c.SealedClientSecret == "" {
			return nil, fmt.Errorf("the oauthRefresh's clientAuth %s needs a sealedClientSecret", c.ClientAuth)
		}
		if sealed.CheckForm(c.SealedClientSecret, MaxValue) != nil {
			return nil, fmt.Errorf("the oauthRefresh's sealedClientSecret is not the base64 of a seal of 1 to %d bytes", MaxValue)
		}
	case ClientAuthNone:
		if c.SealedClientSecret != "" {
			return nil, fmt.Errorf("the oauthRefresh's clientAuth %s takes no sealedClientSecret", ClientAuthNone)
		}
	default:
		return nil, fmt.Errorf("the oauthRefresh's clientAuth is none of %s, %s and %s", ClientAuthBasic, ClientAuthPost, ClientAuthNone)
	}
	if len(c.Scope) > MaxScope || strings.ContainsFunc(c.Scope, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\\' }) {
		return nil, fmt.Errorf("the oauthRefresh's scope is longer than %d bytes or holds a character RFC 6749 §3.3 does not allow", MaxScope)
	}
	return &c, nil
}

// checkBindings returns what bs bind, or refuses more than MaxBindings
// bindings, a placeholder that is not 1 to MaxPlaceholder visible ASCII characters or that is or
// holds another, since a secret is put in place of each exact occurrence of one, and a binding to
// a secret the table does not hold. These are the Machine API's checks of a spec's bindings,
// stated again here because the gateway imports no API but this one.
func checkBindings(bs []Binding, secrets map[SecretRef]Bound) ([]Bound, error) {
	if len(bs) > MaxBindings {
		return nil, fmt.Errorf("binds more than %d placeholders", MaxBindings)
	}
	bound := make([]Bound, 0, len(bs))
	for i, b := range bs {
		if b.Placeholder == "" || len(b.Placeholder) > MaxPlaceholder ||
			strings.ContainsFunc(b.Placeholder, func(c rune) bool { return c <= ' ' || c > '~' }) {
			return nil, fmt.Errorf("bindings[%d]: the placeholder is not 1 to %d visible ASCII characters", i, MaxPlaceholder)
		}
		for _, o := range bs[:i] {
			if strings.Contains(o.Placeholder, b.Placeholder) || strings.Contains(b.Placeholder, o.Placeholder) {
				return nil, fmt.Errorf("bindings[%d]: the placeholder is or holds another binding's, or another holds it", i)
			}
		}
		s, ok := secrets[b.Secret]
		if !ok {
			return nil, fmt.Errorf("bindings[%d]: binds %s/%s, which the table holds no secret of", i, b.Secret.Caller, b.Secret.Name)
		}
		if b.Paused != nil {
			if err := checkPause(*b.Paused, s); err != nil {
				return nil, fmt.Errorf("bindings[%d]: %w", i, err)
			}
		}
		s.Placeholder, s.Paused = b.Placeholder, b.Paused
		bound = append(bound, s)
	}
	return bound, nil
}

// checkPause refuses a pause of a binding to s, which is not an llm secret, or whose reason is empty,
// above MaxPauseReason bytes, not UTF-8 or holds a character that is not printable.
func checkPause(p Pause, s Bound) error {
	if s.LLM == nil {
		return errors.New("paused is for the binding of an " + ProviderLLM + " secret alone")
	}
	if p.Reason == "" || len(p.Reason) > MaxPauseReason || !utf8.ValidString(p.Reason) ||
		strings.ContainsFunc(p.Reason, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return fmt.Errorf("the pause's reason is not 1 to %d bytes of printable characters", MaxPauseReason)
	}
	return nil
}

// Fields returns the fields of s that its seal binds (mvmd ADR 0104 item 5), as the Machine API's
// SecretRequest.Fields gives them for the same secret.
func (s Secret) Fields() sealed.Fields {
	f := sealed.Fields{Caller: s.Caller, Name: s.Name, Hosts: slices.Clone(s.Hosts), PathPrefix: s.PathPrefix, Body: s.Body, Query: s.Query, Provider: s.Provider}
	if h := s.Header; h != nil {
		f.Header = &sealed.Header{Name: h.Name, Scheme: h.Scheme}
	}
	if a := s.GitHubApp; a != nil {
		f.GitHubApp = &sealed.GitHubApp{AppID: a.AppID, InstallationID: a.InstallationID, API: a.API}
	}
	if o := s.OAuth; o != nil {
		f.OAuthRefresh = &sealed.OAuthRefresh{TokenURL: o.TokenURL, ClientID: o.ClientID, ClientAuth: o.ClientAuth, Scope: o.Scope}
	}
	if l := s.LLM; l != nil {
		f.LLM = &sealed.LLM{Provider: l.Provider, BasePath: l.BasePath, KeyHeader: l.KeyHeader, RemoteTools: l.RemoteTools, AllowedModels: slices.Clone(l.AllowedModels)}
	}
	return f
}

// CheckValue refuses an opened value the gateway does not put in for a secret of provider: an
// empty one, one above MaxValue bytes, one that is not UTF-8, and one holding a control character
// other than a tab, which a header value cannot carry, but for a GitHub App's key, which is PEM,
// the line breaks PEM has (CR and LF). These are the rules the Machine API stated for a plaintext
// value before spec release 7 (mvmd ADR 0104 item 6). No refusal quotes the value.
func CheckValue(provider string, v []byte) error {
	breaks := provider == ProviderGitHubApp
	switch {
	case len(v) == 0:
		return errors.New("the value opened is empty")
	case len(v) > MaxValue:
		return fmt.Errorf("the value opened is above %d bytes", MaxValue)
	case !utf8.Valid(v):
		return errors.New("the value opened is not UTF-8")
	case slices.ContainsFunc([]rune(string(v)), func(c rune) bool {
		return c != '\t' && (c < 0x20 || c == 0x7f) && !(breaks && (c == '\n' || c == '\r'))
	}):
		return errors.New("the value opened holds a control character other than a tab, and for a " + ProviderGitHubApp + " secret a line break")
	}
	return nil
}

// CheckClientSecret refuses an opened client secret: an empty one, one above MaxValue bytes, one
// that is not UTF-8, and one holding a control character.
func CheckClientSecret(v []byte) error {
	if len(v) == 0 || len(v) > MaxValue || !utf8.Valid(v) || strings.ContainsFunc(string(v), func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return fmt.Errorf("the client secret opened is empty, above %d bytes, not UTF-8, or holds a control character", MaxValue)
	}
	return nil
}
