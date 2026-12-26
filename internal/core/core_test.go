package core_test

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/core"
)

// destination returns the destination s writes, "*." before a wildcard's name and ":<port>" after
// it, port 443 when it names none.
func destination(s string) core.Destination {
	name, port, ok := strings.Cut(s, ":")
	p := uint16(443)
	if ok {
		n, _ := strconv.ParseUint(port, 10, 16)
		p = uint16(n)
	}
	name, wildcard := strings.CutPrefix(name, "*.")
	return core.NewDestination(name, wildcard, p)
}

func TestDestination_Matches(t *testing.T) {
	tests := []struct {
		dest, host string
		port       uint16
		want       bool
	}{
		{"api.example.com", "api.example.com", 443, true},
		{"api.example.com", "api.example.com", 80, false},
		{"api.example.com", "www.example.com", 443, false},
		{"api.example.com", "API.example.com", 443, false},
		{"git.example.com:22", "git.example.com", 22, true},
		{"git.example.com:22", "git.example.com", 443, false},
		{"*.example.com", "a.example.com", 443, true},
		{"*.example.com", "a.b.example.com", 443, true},
		{"*.example.com", "example.com", 443, false},
		{"*.example.com", "aexample.com", 443, false},
		{"*.example.com", ".example.com", 443, false},
		{"*.example.com", "a..example.com", 443, false},
		{"*.example.com", "a b.example.com", 443, false},
		{"*.example.com", "evil.com/.example.com", 443, false},
	}
	for _, tt := range tests {
		t.Run(tt.dest+" "+tt.host, func(t *testing.T) {
			assert.Equal(t, tt.want, destination(tt.dest).Matches(tt.host, tt.port))
		})
	}
}

func TestBinding_AllowsPathOnlyUnderItsPrefixOnceThePathIsClean(t *testing.T) {
	under := core.Binding{PathPrefix: "/repos/a"}
	dir := core.Binding{PathPrefix: "/repos/a/"}
	for _, tt := range []struct {
		path      string
		under     bool
		dir       bool
		rationale string
	}{
		{"/repos/a", true, false, "the prefix itself, which a prefix ending in / does not hold"},
		{"/repos/a/", true, true, "the prefix as a directory"},
		{"/repos/a/issues", true, true, "a path below it"},
		{"/repos/a/x/./y", true, true, "a . segment is resolved"},
		{"/repos/a/x/../y", true, true, "a .. that stays below the prefix"},
		{"/repos/a/%69ssues", true, true, "an encoded character is decoded once"},
		{"/repos/a/x/..", true, true, "a last .. leaves a directory"},
		{"/repos/ab", false, false, "a sibling that shares the prefix's characters but not its segment"},
		{"/repos/b", false, false, "another path"},
		{"/repos", false, false, "a path above it"},
		{"/repos/a/../b", false, false, "a .. that leaves the prefix"},
		{"/repos/a/%2e%2e/b", false, false, "an encoded .. that leaves the prefix"},
		{"/repos/a/%2E%2E/b", false, false, "the same in upper case"},
		{"/repos/a/.%2e/b", false, false, "half encoded"},
		{"/repos/a/..;/b", false, false, "a .. with a parameter, which some servers read as .."},
		{"/repos/a%2f..%2fb", false, false, "an encoded /, which a destination may or may not split at"},
		{"/repos/a/x%5c..%5cy", false, false, "an encoded \\"},
		{"/repos/a/x\\..\\y", false, false, "a \\, which some servers read as /"},
		{"/repos/a//../b", false, false, "an empty segment, which some servers merge"},
		{"/repos/b//../a/x", false, false, "an empty segment a .. pops, which reads as /repos/a/x merged and /repos/b/a/x not"},
		{"/repos/a//x", false, false, "an empty segment below the prefix"},
		{"/repos/b%2f..%2fa/x", false, false, "an encoded / that reads as /repos/a/x decoded and under /repos not"},
		{"/repos/a%2fx", false, false, "an encoded / that reads as below the prefix decoded and as a sibling not"},
		{"/repos/a/%252e%252e/b", false, false, "a % left after decoding, which a destination may decode again"},
		{"/repos/a/%zz", false, false, "an encoding that does not decode"},
		{"/repos/a/%00", false, false, "a control character"},
		{"/../repos/a", false, false, "a .. above the root"},
		{"*", false, false, "no path"},
		{"repos/a", false, false, "a path that does not begin with /"},
	} {
		assert.Equal(t, tt.under, under.AllowsPath(tt.path), "%s under /repos/a: %s", tt.path, tt.rationale)
		assert.Equal(t, tt.dir, dir.AllowsPath(tt.path), "%s under /repos/a/: %s", tt.path, tt.rationale)
	}
	none := core.Binding{}
	for _, p := range []string{"/", "/repos/a/../b", "*", "/x%2f"} {
		assert.True(t, none.AllowsPath(p), "a secret with no path prefix is put in on every path: %s", p)
	}
}

func TestDestination_StringNamesItsPortAndWildcard(t *testing.T) {
	assert.Equal(t, "api.example.com:443", destination("api.example.com").String())
	assert.Equal(t, "*.example.com:8443", destination("*.example.com:8443").String())
}

func TestWorkspace_PermitsInterceptsAndPermitsNameByItsDestinations(t *testing.T) {
	w := core.Workspace{
		Destinations: []core.Destination{destination("api.example.com"), destination("*.github.com:22")},
		Intercepted:  []core.Destination{destination("api.example.com")},
	}
	assert.True(t, w.Permits("api.example.com", 443))
	assert.False(t, w.Permits("api.example.com", 80), "a destination is one port")
	assert.True(t, w.Permits("x.github.com", 22))
	assert.True(t, w.Intercepts("api.example.com", 443))
	assert.False(t, w.Intercepts("x.github.com", 22), "a destination no secret is put in for is not intercepted")
	assert.True(t, w.PermitsName("x.github.com"), "a name is permitted whatever the destination's port")
	assert.False(t, w.PermitsName("github.com"), "a wildcard permits the names below it alone")
	assert.False(t, w.PermitsName("example.com"))
}

func TestWorkspace_OnTheInternetPermitsEveryHostButPort25AndNamesNone(t *testing.T) {
	w := core.Workspace{Destinations: []core.Destination{destination("mail.example.com:25")}}
	assert.False(t, w.Permits("web.example.org", 443), "control: without the internet")
	assert.False(t, w.PermitsName("web.example.org"), "control: without the internet")
	w.Internet = true
	for _, host := range []string{"web.example.org", "a_b.example.org", "93.184.215.14", "2606:4700::1111"} {
		for _, port := range []uint16{22, 80, 443, 5432, 65535} {
			assert.True(t, w.Permits(host, port), "%s:%d", host, port)
		}
		assert.False(t, w.Permits(host, 25), host)
		assert.False(t, w.Names(host, 443), "%s: only the workspace's hosts name one", host)
	}
	assert.True(t, w.Permits("mail.example.com", 25), "a destination the caller names stays one")
	assert.True(t, w.PermitsName("web.example.org"))
	for _, host := range []string{"", ".", "a..b", "web.example.org.", "-a.example", "a b", "fe80::1%eth0", "UPPER.example"} {
		assert.False(t, w.Permits(host, 443), "%q", host)
		assert.False(t, w.PermitsName(host), "%q", host)
	}
}

func TestWorkspace_LLMBindingByItsSecretsName(t *testing.T) {
	w := core.Workspace{LLM: []core.Binding{{Placeholder: "KEY", Secret: core.SecretRef{Caller: "alice", Name: "anthropic"}}}}
	b, ok := w.LLMBinding("anthropic")
	require.True(t, ok)
	assert.Equal(t, "KEY", b.Placeholder)
	_, ok = w.LLMBinding("openai")
	assert.False(t, ok)
}

func TestBinding_AllowsItsHostsAndLLMItsModels(t *testing.T) {
	b := core.Binding{Hosts: []core.Destination{destination("api.github.com")}, LLM: &core.LLM{AllowedModels: []string{"m1"}}}
	assert.True(t, b.Allows("api.github.com", 443))
	assert.False(t, b.Allows("api.github.com", 80))
	assert.False(t, b.Allows("github.com", 443))
	assert.True(t, b.LLM.Allows("m1"))
	assert.False(t, b.LLM.Allows("m2"))
}

func TestValue_PrintsAsSetAndNeverAsItself(t *testing.T) {
	v := core.Value("s3cret")
	assert.Equal(t, "<set>", v.String())
	assert.Equal(t, "<set>", v.GoString())
	assert.Equal(t, "", core.Value("").String(), "the empty value is one the gateway lacks")
	assert.Equal(t, "alice/github", core.SecretRef{Caller: "alice", Name: "github"}.String())
}

func TestRules_LookUpAWorkspaceByItsSourceOrEitherOfItsSockets(t *testing.T) {
	r := core.NewRules(netip.MustParseAddr("10.88.0.1"), []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16")},
		[]netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")})
	src := netip.MustParseAddr("10.88.0.2")
	r.Add(core.Workspace{ID: "by-source"}, src)
	r.Add(core.Workspace{ID: "by-socket", Socket: "/run/a/proxy.sock", LLMSocket: "/run/a/llm.sock"}, netip.Addr{})

	assert.Equal(t, netip.MustParseAddr("10.88.0.1"), r.Listen())
	own, mistaken := netip.MustParsePrefix("93.184.215.7/24"), netip.MustParsePrefix("93.184.216.7/0")
	assert.Equal(t, core.Networks{
		Own:        []netip.Addr{own.Addr(), mistaken.Addr(), netip.MustParseAddr("10.88.0.1")},
		Neighbours: []netip.Prefix{netip.MustParsePrefix("93.184.215.0/24")},
		Workspaces: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16")},
		Forbidden:  []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")},
	}, r.Networks([]netip.Prefix{own, mistaken}), "the address the gateway listens at is the host's own")
	assert.Equal(t, 2, r.Workspaces())
	w, ok := r.Lookup(src)
	require.True(t, ok)
	assert.Equal(t, "by-source", w.ID)
	_, ok = r.Lookup(netip.MustParseAddr("10.88.0.3"))
	assert.False(t, ok)
	for _, path := range []string{"/run/a/proxy.sock", "/run/a/llm.sock"} {
		w, ok = r.LookupSocket(path)
		require.True(t, ok, path)
		assert.Equal(t, "by-socket", w.ID, path)
	}
	_, ok = r.LookupSocket("/run/b/proxy.sock")
	assert.False(t, ok)
	var ids []string
	for w := range r.All() {
		ids = append(ids, w.ID)
	}
	assert.ElementsMatch(t, []string{"by-source", "by-socket"}, ids)
}

func TestMeter_CountsEachMinute(t *testing.T) {
	m := core.NewMeter()
	u := core.Use{Workspace: "ws", Secret: core.SecretRef{Caller: "alice", Name: "anthropic"}}
	now := time.Date(2026, 12, 20, 10, 0, 30, 0, time.UTC)
	next := now.Add(time.Minute)
	m.Refuse(u, "m1", now)
	m.Count(u, "m1", now, 60, 50, false)
	m.Refuse(u, "m2", next)

	assert.Empty(t, m.Take(now), "a minute that has not ended is not taken")
	got := m.Take(next.Add(time.Minute))
	require.Len(t, got, 2)
	minute := now.Truncate(time.Minute)
	assert.Equal(t, core.Usage{Workspace: "ws", Secret: u.Secret, Model: "m1", Minute: minute, Requests: 1, InputTokens: 60, OutputTokens: 50, Refused: 1}, got[0])
	assert.Equal(t, core.Usage{Workspace: "ws", Secret: u.Secret, Model: "m2", Minute: minute.Add(time.Minute), Refused: 1}, got[1])
	assert.Empty(t, m.Take(next.Add(time.Minute)), "what was taken is forgotten")
}
