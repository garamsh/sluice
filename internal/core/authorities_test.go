package core_test

import (
	"errors"
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/core"
)

// authority stands in for a workspace's CA: the destinations it was made for.
type authority struct{ hosts []core.Destination }

func (a *authority) Covers(host string, port uint16) bool {
	for _, d := range a.hosts {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

func (a *authority) CertificatePEM() []byte { return nil }

func (a *authority) Issue(string, uint16, time.Time) (core.Certificate, error) {
	return core.Certificate{}, nil
}

// authorities stands in for the place the CAs are kept: what it keeps, what it was asked to make
// and remove, and the errors it answers.
type authorities struct {
	kept      map[string]core.Authority
	reads     int
	readErr   error
	made      []string
	madeAt    []time.Time
	makeErr   error
	removed   []string
	removeErr error
}

func (s *authorities) Kept() (map[string]core.Authority, error) {
	s.reads++
	if s.readErr != nil {
		return nil, s.readErr
	}
	out := map[string]core.Authority{}
	maps.Copy(out, s.kept)
	return out, nil
}

func (s *authorities) Make(id string, hosts []core.Destination, now time.Time) (core.Authority, error) {
	if s.makeErr != nil {
		return nil, s.makeErr
	}
	s.made, s.madeAt = append(s.made, id), append(s.madeAt, now)
	a := &authority{hosts: hosts}
	if s.kept == nil {
		s.kept = map[string]core.Authority{}
	}
	s.kept[id] = a
	return a, nil
}

func (s *authorities) Remove(id string) error {
	s.removed = append(s.removed, id)
	if s.removeErr != nil {
		return s.removeErr
	}
	delete(s.kept, id)
	return nil
}

// caRules returns rules that hold each workspace of ws, by its id, intercepting its hosts on 443.
func caRules(ws map[string][]string) core.Rules {
	r := core.NewRules(netip.MustParseAddr("10.0.0.1"), nil, nil)
	src := netip.MustParseAddr("10.0.0.10")
	for id, hosts := range ws {
		w := core.Workspace{ID: id}
		for _, h := range hosts {
			w.Intercepted = append(w.Intercepted, core.NewDestination(h, false, 443))
		}
		r.Add(w, src)
		src = src.Next()
	}
	return r
}

func TestCAs_MakeACAForAnInterceptedWorkspaceAndKeepItWithItsFirstHosts(t *testing.T) {
	port := &authorities{}
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	cas := core.NewCAs(port, func() time.Time { return at })

	got, err := cas.For(caRules(map[string][]string{"w-a": {"api.example.com"}, "w-b": nil}))
	require.NoError(t, err)
	require.Contains(t, got, "w-a")
	assert.NotContains(t, got, "w-b", "a workspace with no intercepted destination has no CA")
	assert.Equal(t, []string{"w-a"}, port.made)
	assert.Equal(t, []time.Time{at}, port.madeAt, "a CA is made at the clock given")
	assert.Empty(t, cas.Take(got))

	again, err := cas.For(caRules(map[string][]string{"w-a": {"api.example.com", "other.example.com"}}))
	require.NoError(t, err)
	assert.Same(t, got["w-a"], again["w-a"], "a workspace keeps the CA it has")
	assert.False(t, again["w-a"].Covers("other.example.com", 443), "the CA keeps the hosts it was made for")
	assert.Equal(t, []string{"w-a"}, port.made, "no second CA is made")
	assert.Equal(t, 1, port.reads, "the kept CAs are read before the first rules alone")
}

func TestCAs_RemoveTheCAOfAWorkspaceTheRulesTakenNoLongerHold(t *testing.T) {
	kept := &authority{hosts: []core.Destination{core.NewDestination("api.example.com", false, 443)}}
	port := &authorities{kept: map[string]core.Authority{"w-gone": kept, "w-a": kept}}
	cas := core.NewCAs(port, time.Now)

	got, err := cas.For(caRules(map[string][]string{"w-a": nil}))
	require.NoError(t, err)
	assert.Same(t, kept, got["w-a"], "the first rules take the CA the port kept")
	assert.Empty(t, port.removed, "nothing is removed before the rules are taken")
	assert.Empty(t, cas.Take(got))
	assert.Equal(t, []string{"w-gone"}, port.removed, "the first rules remove what was kept for a workspace they do not hold")

	got, err = cas.For(caRules(nil))
	require.NoError(t, err)
	port.removeErr = errors.New("read-only")
	failed := cas.Take(got)
	assert.Equal(t, []string{"w-gone", "w-a"}, port.removed)
	require.Contains(t, failed, "w-a", "a removal that failed is reported by workspace")
}

func TestCAs_RulesNotTakenLeaveTheCAsAsTheyWere(t *testing.T) {
	port := &authorities{}
	cas := core.NewCAs(port, time.Now)
	_, err := cas.For(caRules(map[string][]string{"w-a": {"api.example.com"}}))
	require.NoError(t, err)

	got, err := cas.For(caRules(nil))
	require.NoError(t, err)
	assert.Equal(t, 2, port.reads, "until rules are taken, the CAs are the ones the port keeps")
	assert.Empty(t, cas.Take(got))
	assert.Equal(t, []string{"w-a"}, port.removed, "a CA kept for rules that were not taken is removed with the first rules taken")
}

func TestCAs_RefuseRulesWhoseCAsCannotBeReadOrMade(t *testing.T) {
	port := &authorities{readErr: errors.New("permission denied")}
	cas := core.NewCAs(port, time.Now)
	_, err := cas.For(caRules(nil))
	require.ErrorContains(t, err, "read the workspaces' CAs")

	port.readErr, port.makeErr = nil, errors.New("disk full")
	_, err = cas.For(caRules(map[string][]string{"w-a": {"api.example.com"}}))
	require.ErrorContains(t, err, "make the CA of workspace w-a")
}
