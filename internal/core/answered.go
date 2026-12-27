package core

import (
	"net/netip"
	"sync"
)

// maxAnswered is the most pairs of an address and a name a workspace keeps in Answered: 16 addresses,
// a DNS answer's most, for each of the 256 hosts a table may give it.
const maxAnswered = 4096

// Answered is which of its destinations' names each workspace was answered an address for, so that a
// connection to the address alone can be told by the name (sluice ADR 0029). It opens no address: the
// name is resolved again for the connection.
type Answered struct {
	mu sync.Mutex
	// at holds each workspace's pairs by its id, with the count of the answer that gave each last.
	at    map[string]map[answeredAt]uint64
	count uint64
}

type answeredAt struct {
	addr netip.Addr
	name string
}

// NewAnswered returns an Answered that holds nothing.
func NewAnswered() *Answered { return &Answered{at: map[string]map[answeredAt]uint64{}} }

// Add holds that the workspace id was answered addrs for name. Beyond maxAnswered pairs it forgets
// those answered longest ago.
func (s *Answered) Add(id, name string, addrs []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at[id] == nil {
		s.at[id] = map[answeredAt]uint64{}
	}
	pairs := s.at[id]
	s.count++
	for _, a := range addrs {
		pair := answeredAt{plain(a), name}
		if _, held := pairs[pair]; !held && len(pairs) >= maxAnswered {
			var oldest answeredAt
			first := s.count + 1
			for p, n := range pairs {
				if n < first {
					oldest, first = p, n
				}
			}
			delete(pairs, oldest)
		}
		pairs[pair] = s.count
	}
}

// Name returns the name w was answered a for that w may ask for on port, and false when there is none.
// Of several, one that may be at an internal address comes first, then the one answered last.
func (s *Answered) Name(w Workspace, a netip.Addr, port uint16) (string, bool) {
	a = plain(a)
	s.mu.Lock()
	defer s.mu.Unlock()
	var name string
	var reach Reach
	var last uint64
	for p, n := range s.at[w.ID] {
		if p.addr != a || !w.Names(p.name, port) {
			continue
		}
		if r := w.Reach(p.name, port); name == "" || r > reach || r == reach && n > last {
			name, reach, last = p.name, r, n
		}
	}
	return name, name != ""
}

// Keep forgets what was answered to a workspace that rules does not hold.
func (s *Answered) Keep(rules Rules) {
	held := map[string]bool{}
	for w := range rules.All() {
		held[w.ID] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.at {
		if !held[id] {
			delete(s.at, id)
		}
	}
}
