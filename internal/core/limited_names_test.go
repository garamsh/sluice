package core_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/core"
)

var limitedStart = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

func limited(t *testing.T, name string, ports ...uint16) core.LimitedName {
	n, err := core.NewLimitedName(name, ports...)
	require.NoError(t, err)
	return n
}

func addrs(as ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range as {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestNewLimitedName_TakesADNSNameWithPortsAndRefusesTheRest(t *testing.T) {
	assert.Equal(t, "www.example.com", limited(t, "WWW.Example.com", 80, 443).Name())
	for _, bad := range []string{"", "93.184.215.10", "::1", "*.example.com", "www.example.com.", "a b"} {
		_, err := core.NewLimitedName(bad, 443)
		assert.Error(t, err, bad)
	}
	for _, bad := range [][]uint16{nil, {443, 0}} {
		_, err := core.NewLimitedName("www.example.com", bad...)
		assert.Error(t, err, bad)
	}
}

func TestLimitedNames_CloseEveryFormOfAnAddressOnThePortsTheNameDoesNotList(t *testing.T) {
	forms := []string{"93.184.215.10", "::ffff:93.184.215.10", "64:ff9b::5db8:d70a"}
	for _, at := range forms {
		l := core.NewLimitedNames([]core.LimitedName{limited(t, "www.example.com", 80, 443)})
		l.Answer("www.example.com", addrs(at, "2606:2800::1"), true, limitedStart)
		for _, a := range append(addrs(forms...), addrs("2606:2800::1", "2606:2800::1%eth0")...) {
			assert.True(t, l.Closes(a, 22), "found at %s, reached at %v", at, a)
			assert.False(t, l.Closes(a, 443), "found at %s, reached at %v", at, a)
		}
		for _, a := range addrs("93.184.215.11", "64:ff9b::5db8:d70b", "2606:2800::2") {
			assert.False(t, l.Closes(a, 22), "another address, %v", a)
		}
	}
}

func TestLimitedNames_OpenAnAddressOfSeveralOnThePortsOfEach(t *testing.T) {
	l := core.NewLimitedNames([]core.LimitedName{limited(t, "a.example.com", 80), limited(t, "b.example.com", 443)})
	at := addrs("93.184.215.10")
	for _, name := range []string{"a.example.com", "b.example.com"} {
		l.Answer(name, at, true, limitedStart)
	}
	assert.Equal(t, []bool{false, false, true}, []bool{l.Closes(at[0], 80), l.Closes(at[0], 443), l.Closes(at[0], 22)})
}

func TestLimitedNames_KeepAnAddressForAnHourAfterTheNameLeavesIt(t *testing.T) {
	const name = "www.example.com"
	l := core.NewLimitedNames([]core.LimitedName{limited(t, name, 443)})
	before, after := addrs("93.184.215.10"), addrs("93.184.215.11")
	answer := func(at []netip.Addr, whole bool, since time.Duration) []netip.Addr {
		added, _ := l.Answer(name, at, whole, limitedStart.Add(since))
		return added
	}
	assert.Equal(t, before, answer(before, true, 0))
	assert.Empty(t, answer(before, true, 24*time.Hour), "it is known already")
	assert.Equal(t, after, answer(after, true, 25*time.Hour))
	assert.Empty(t, answer(after, true, 26*time.Hour-time.Second))
	assert.True(t, l.Closes(before[0], 22), "within the hour")
	answer(after, false, 27*time.Hour)
	assert.True(t, l.Closes(before[0], 22), "a lookup that failed in part takes nothing back")
	answer(before, true, 28*time.Hour)
	answer(after, true, 29*time.Hour)
	assert.True(t, l.Closes(before[0], 22), "it came back, so its hour begins again")
	answer(after, true, 30*time.Hour)
	assert.False(t, l.Closes(before[0], 22), "past the hour")
	assert.True(t, l.Closes(after[0], 22))
}

func TestLimitedNames_AreKnownForTenMinutesAfterAWholeAnswerWithAPublicAddress(t *testing.T) {
	const name = "www.example.com"
	for what, tt := range map[string]struct {
		at    []netip.Addr
		whole bool
		found bool
	}{
		"a public address":                        {addrs("93.184.215.10"), true, true},
		"a public address and a private one":      {addrs("10.1.2.3", "2606:2800::1"), true, true},
		"one family alone answered":               {addrs("93.184.215.10"), false, false},
		"no address":                              {nil, true, false},
		"a private address alone":                 {addrs("10.1.2.3"), true, false},
		"the address of a VPN's fake range alone": {addrs("198.18.0.5"), true, false},
	} {
		t.Run(what, func(t *testing.T) {
			l := core.NewLimitedNames([]core.LimitedName{limited(t, name, 443), limited(t, "other.example.com", 443)})
			l.Answer("other.example.com", addrs("93.184.215.12"), true, limitedStart.Add(time.Minute))
			assert.False(t, l.AllKnown(limitedStart), "one was never found")
			_, found := l.Answer(name, tt.at, tt.whole, limitedStart)
			assert.Equal(t, tt.found, found)
			assert.Equal(t, tt.found, l.Known(name, limitedStart.Add(10*time.Minute)))
			assert.Equal(t, tt.found, l.AllKnown(limitedStart.Add(10*time.Minute)))
			assert.False(t, l.AllKnown(limitedStart.Add(10*time.Minute+time.Second)))
		})
	}
	assert.True(t, core.NewLimitedNames(nil).AllKnown(limitedStart), "with no name nothing is unknown")
}
