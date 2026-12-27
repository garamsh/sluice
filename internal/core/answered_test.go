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
	s.Add("one", "db.example.com", []netip.Addr{a})
	name, ok := s.Name(one, a, 5432)
	assert.True(t, ok)
	assert.Equal(t, "db.example.com", name)
	_, ok = s.Name(two, a, 5432)
	assert.False(t, ok, "another workspace, which may ask for the same name")
	_, ok = s.Name(one, a, 5433)
	assert.False(t, ok, "a port the workspace may not ask for")

	s.Add("one", "other.example.com", []netip.Addr{a})
	name, _ = s.Name(one, a, 5432)
	assert.Equal(t, "other.example.com", name, "the one answered last")
	one.Internal = hosts[:1]
	name, _ = s.Name(one, a, 5432)
	assert.Equal(t, "db.example.com", name, "one that may be internal comes first")

	rules := core.NewRules(netip.Addr{}, nil, nil)
	rules.Add(two, netip.MustParseAddr("10.88.0.6"))
	s.Keep(rules)
	_, ok = s.Name(one, a, 5432)
	assert.False(t, ok, "a workspace that was taken out")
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
		_, ok := s.Name(w, at(i), 5432)
		assert.Equal(t, want, ok, i)
	}
}
