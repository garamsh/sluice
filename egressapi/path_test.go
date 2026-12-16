package egressapi_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

func TestBound_AllowsPathOnlyUnderItsPrefixOnceThePathIsClean(t *testing.T) {
	under := egressapi.Bound{PathPrefix: "/repos/a"}
	dir := egressapi.Bound{PathPrefix: "/repos/a/"}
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
	none := egressapi.Bound{}
	for _, p := range []string{"/", "/repos/a/../b", "*", "/x%2f"} {
		assert.True(t, none.AllowsPath(p), "a secret with no path prefix is put in on every path: %s", p)
	}
}

func TestIsPathPrefix_TakesAPrefixInCleanFormOnly(t *testing.T) {
	for _, p := range []string{"/", "/v1", "/v1/", "/repos/a/b-c_d.e~f", "/" + strings.Repeat("a", egressapi.MaxPathPrefix-1)} {
		assert.True(t, egressapi.IsPathPrefix(p), p)
	}
	for _, p := range []string{"", "v1", "/v1/../v2", "/v1/./x", "/v1//x", "/v1/%61", "/v1?x", "/v1#x", "/v1\\x", "/v 1", "/v1/é",
		"/" + strings.Repeat("a", egressapi.MaxPathPrefix)} {
		assert.False(t, egressapi.IsPathPrefix(p), p)
	}
}

func TestTable_CheckCarriesASecretsPathPrefixAndRefusesOneNotInCleanForm(t *testing.T) {
	tb := validTable()
	tb.Secrets[0].PathPrefix = "/repos/a"
	r, err := tb.Check()
	require.NoError(t, err)
	a, ok := r.Lookup(netip.MustParseAddr("10.88.0.2"))
	require.True(t, ok)
	require.Len(t, a.Bindings, 1)
	assert.Equal(t, "/repos/a", a.Bindings[0].PathPrefix)
	assert.True(t, a.Bindings[0].AllowsPath("/repos/a/issues"))
	assert.False(t, a.Bindings[0].AllowsPath("/repos/b"))
	assert.Equal(t, "/repos/a", tb.Secrets[0].Fields().PathPrefix, "the seal binds the path prefix")

	for _, p := range []string{"repos", "/repos/../a", "/repos/%61", "/repos?a"} {
		tb.Secrets[0].PathPrefix = p
		_, err := tb.Check()
		assert.Error(t, err, p)
	}
}
