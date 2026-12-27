package core_test

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/sluice/internal/core"
)

func TestAnswered_TellsANameToTheWorkspaceItWasAnsweredToAlone(t *testing.T) {
	a := netip.MustParseAddr("93.184.215.14")
	hosts := []core.Destination{core.NewDestination("db.example.com", false, 5432), core.NewDestination("other.example.com", false, 5432)}
	one, two := core.Workspace{ID: "one", Destinations: hosts}, core.Workspace{ID: "two", Destinations: hosts}
	s := core.NewAnswered()
	names := func(w core.Workspace, port uint16) []string { n, _ := s.Names(w, a, port); return n }
	s.Add("one", "db.example.com", []netip.Addr{a})
	assert.Equal(t, []string{"db.example.com"}, names(one, 5432))
	assert.Empty(t, names(two, 5432), "another workspace, which may ask for the same name")
	assert.Empty(t, names(one, 5433), "a port the workspace may not ask for")

	s.Add("one", "other.example.com", []netip.Addr{a})
	assert.Equal(t, []string{"other.example.com", "db.example.com"}, names(one, 5432), "the one answered last first")
	one.Internal = hosts[:1]
	assert.Equal(t, []string{"db.example.com", "other.example.com"}, names(one, 5432), "one that may be internal comes first")

	rules := core.NewRules(netip.Addr{}, nil, nil)
	rules.Add(two, netip.MustParseAddr("10.88.0.6"))
	s.Keep(rules)
	assert.Empty(t, names(one, 5432), "a workspace that was taken out")
}

func TestAnswered_ForgetsWhatWasAnsweredLongestAgo(t *testing.T) {
	w := core.Workspace{ID: "one", Destinations: []core.Destination{core.NewDestination("example.com", true, 5432)}}
	s := core.NewAnswered()
	at := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{93, 184, byte(i >> 8), byte(i)}) }
	for i := range 4096 {
		s.Add("one", fmt.Sprintf("n%d.example.com", i), []netip.Addr{at(i)})
	}
	s.Add("one", "n0.example.com", []netip.Addr{at(0)})
	s.Add("one", "new.example.com", []netip.Addr{at(5000)})
	for i, want := range map[int]bool{0: true, 1: false, 2: true, 4095: true, 5000: true} {
		names, _ := s.Names(w, at(i), 5432)
		assert.Equal(t, want, len(names) == 1, i)
	}
}

func TestAnswered_ANameIsAloneOnlyWhereNoOtherWasAnsweredWithItsAddress(t *testing.T) {
	a, b := netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("93.184.215.15")
	w := core.Workspace{ID: "one", Destinations: []core.Destination{core.NewDestination("db.example.com", false, 5432), core.NewDestination("web.example.com", false, 443)}}
	s := core.NewAnswered()
	s.Add("one", "db.example.com", []netip.Addr{a})
	s.Add("one", "web.example.com", []netip.Addr{b})
	s.Add("two", "web.example.com", []netip.Addr{a})
	names, alone := s.Names(w, a, 5432)
	assert.Equal(t, []string{"db.example.com"}, names)
	assert.True(t, alone, "another address's name and another workspace's do not count")
	_, alone = s.Names(w, b, 5432)
	assert.False(t, alone, "no name fits the port")

	s.Add("one", "web.example.com", []netip.Addr{a})
	names, alone = s.Names(w, a, 5432)
	assert.Equal(t, []string{"db.example.com"}, names)
	assert.False(t, alone, "a name on another port")
	w.Destinations = w.Destinations[:1]
	_, alone = s.Names(w, a, 5432)
	assert.False(t, alone, "a name the table held")
}
