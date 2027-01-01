package gateway_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
)

// The ranges a host service is refused for are written twice, in internal/core and in egressapi,
// neither of which exports them, so these tests read them from the source.

// serviceRanges are the variables of both that hold them.
var serviceRanges = []string{"closed", "global6", "metadata", "nat64", "uniqueLocal"}

// rangesOf returns, by package variable, the prefixes written in the non-test files of dir. A
// variable that names another holds its prefixes.
func rangesOf(t *testing.T, dir string) map[string][]string {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)
	values := map[string]ast.Expr{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		require.NoError(t, err)
		for _, d := range parsed.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, s := range g.Specs {
				v := s.(*ast.ValueSpec)
				for i, n := range v.Names {
					if i < len(v.Values) {
						values[n.Name] = v.Values[i]
					}
				}
			}
		}
	}
	var prefixes func(ast.Expr) []string
	prefixes = func(e ast.Expr) []string {
		var out []string
		ast.Inspect(e, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if s, err := strconv.Unquote(n.Value); err == nil {
					if p, err := netip.ParsePrefix(s); err == nil {
						out = append(out, p.String())
					}
				}
			case *ast.Ident:
				if v, ok := values[n.Name]; ok {
					out = append(out, prefixes(v)...)
				}
			}
			return true
		})
		return out
	}
	out := map[string][]string{}
	for name, v := range values {
		if p := prefixes(v); len(p) > 0 {
			slices.Sort(p)
			out[name] = p
		}
	}
	return out
}

func TestHostServiceRanges_AreTheSameInTheAddressCheckAndEgressapi(t *testing.T) {
	inside, published := rangesOf(t, "../core"), rangesOf(t, "../../egressapi")
	// The private ranges admit a host service, and FakeIPs is the closed benchmarking range by name.
	delete(inside, "private")
	delete(inside, "FakeIPs")
	for _, name := range serviceRanges {
		require.NotEmpty(t, inside[name], name)
	}
	assert.Equal(t, inside, published)
}

func TestHostServiceRanges_AreCheckedAlikeAtAndAroundTheirEnds(t *testing.T) {
	listen := netip.MustParseAddr("10.88.0.1")
	carried := netip.MustParsePrefix("64:ff9b::/96").Addr().As16()
	var addrs []netip.Addr
	for name, prefixes := range rangesOf(t, "../core") {
		if !slices.Contains(serviceRanges, name) && name != "private" {
			continue
		}
		for _, s := range prefixes {
			p := netip.MustParsePrefix(s)
			last := p.Addr().AsSlice()
			for i := p.Bits(); i < len(last)*8; i++ {
				last[i/8] |= 0x80 >> (i % 8)
			}
			end, ok := netip.AddrFromSlice(last)
			require.True(t, ok)
			addrs = append(addrs, p.Addr().Prev(), p.Addr(), end, end.Next())
		}
	}
	for _, a := range slices.Clone(addrs) {
		if a.Is4() {
			b := carried
			v4 := a.As4()
			copy(b[12:], v4[:])
			addrs = append(addrs, netip.AddrFrom16(b), netip.AddrFrom16(a.As16()))
		}
	}
	addrs = append(addrs, listen)

	checked := 0
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		checked++
		_, got := egressapi.CheckHostService(netip.AddrPortFrom(a, 443).String(), listen)
		want := core.CheckAddress(a, core.Networks{}, core.ReachInternal)
		switch {
		case a.Is4In6():
			assert.Error(t, got, "%v is not in its shortest form", a)
		case want != nil:
			assert.EqualError(t, got, want.Error(), a.String())
		case a == listen:
			assert.Error(t, got, a.String())
		default:
			assert.NoError(t, got, a.String())
		}
	}
	assert.Greater(t, checked, 100)
}
