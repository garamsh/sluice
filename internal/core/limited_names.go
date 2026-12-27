package core

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// limitedKept is how long an address stays a limited name's after the name stopped leading there.
	limitedKept = time.Hour
	// limitedStale is how long a name's addresses count as known after they were last found.
	limitedStale = 10 * time.Minute
)

// LimitedName is a name whose addresses are reached on Ports alone (sluice ADR 0026).
type LimitedName struct {
	name  string
	ports []uint16
}

// NewLimitedName returns the limited name of name, a DNS name, on ports.
func NewLimitedName(name string, ports ...uint16) (LimitedName, error) {
	name = strings.ToLower(name)
	if _, err := netip.ParseAddr(name); err == nil || !isName(name) {
		return LimitedName{}, fmt.Errorf("%q is not a DNS name", name)
	}
	if len(ports) == 0 || slices.Contains(ports, 0) {
		return LimitedName{}, fmt.Errorf("%s names no port, or port 0", name)
	}
	return LimitedName{name: name, ports: slices.Clone(ports)}, nil
}

// Name returns n's name, lowercase.
func (n LimitedName) Name() string { return n.name }

// LimitedNames are the limited names and the addresses each was found at. An address counts in the
// form plainV4 gives it. One that several names lead to is open on the ports of each.
type LimitedNames struct {
	mu    sync.RWMutex
	names map[string]*limitedAt
}

// limitedAt is where a limited name leads.
type limitedAt struct {
	ports []uint16
	// found is when the name's addresses were last found, zero for never.
	found time.Time
	// left holds the name's addresses, and since when it no longer leads to each, zero while it does.
	left map[netip.Addr]time.Time
}

// NewLimitedNames returns the limited names ns, each found nowhere yet.
func NewLimitedNames(ns []LimitedName) *LimitedNames {
	l := &LimitedNames{names: map[string]*limitedAt{}}
	for _, n := range ns {
		l.names[n.name] = &limitedAt{ports: n.ports, left: map[netip.Addr]time.Time{}}
	}
	return l
}

// Answer takes the addresses a lookup of name gave at now, and returns those the name was not known
// to be at, and whether the name was found. whole is whether the lookup answered for IPv4 and IPv6 both. The name is found when it
// is whole and holds a public address: an address of another kind is refused already, and an answer
// of such alone does not say which public address leads to the name.
func (l *LimitedNames) Answer(name string, addrs []netip.Addr, whole bool, now time.Time) (added []netip.Addr, found bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.names[name]
	at := map[netip.Addr]bool{}
	for _, a := range addrs {
		if CheckAddress(a, Networks{}, ReachPublic) != nil {
			continue
		}
		a = plainV4(a)
		if _, known := n.left[a]; !known {
			added = append(added, a)
		}
		at[a], n.left[a] = true, time.Time{}
	}
	if !whole || len(at) == 0 {
		return added, false
	}
	n.found = now
	for a, left := range n.left {
		switch {
		case at[a]:
		case left.IsZero():
			n.left[a] = now
		case now.Sub(left) >= limitedKept:
			delete(n.left, a)
		}
	}
	return added, true
}

// Closes reports whether a is an address of a limited name, and port one that no name leading there
// lists.
func (l *LimitedNames) Closes(a netip.Addr, port uint16) bool {
	a = plainV4(a)
	l.mu.RLock()
	defer l.mu.RUnlock()
	closed := false
	for _, n := range l.names {
		if _, ok := n.left[a]; !ok {
			continue
		}
		if slices.Contains(n.ports, port) {
			return false
		}
		closed = true
	}
	return closed
}

// Known reports whether name's addresses are known at now: found, and not too long ago.
func (l *LimitedNames) Known(name string, now time.Time) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.names[name].known(now)
}

// AllKnown reports whether every name's addresses are known at now, as with no name they are.
func (l *LimitedNames) AllKnown(now time.Time) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, n := range l.names {
		if !n.known(now) {
			return false
		}
	}
	return true
}

func (n *limitedAt) known(now time.Time) bool {
	return !n.found.IsZero() && now.Sub(n.found) <= limitedStale
}

// plainV4 is plain, with an address in nat64 as the IPv4 address it carries.
func plainV4(a netip.Addr) netip.Addr {
	a = plain(a)
	if nat64.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return a
}
