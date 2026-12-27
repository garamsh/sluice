package core

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// maxRecords bounds the records the gateway holds for its host to read: past it the oldest are
	// forgotten, so a host that does not read cannot grow the gateway.
	maxRecords = 50000
	// maxRecordsAnswer bounds the records one read answers.
	maxRecordsAnswer = 1000
	// maxRefused bounds the refused addresses recorded of one destination in one minute.
	maxRefused = 16
)

// Record is one numbered entry of the ledger, and holds exactly one of the counts.
type Record struct {
	Seq         int64
	SecretUse   *SecretUse
	SealFailure *SealFailure
	LLMUsage    *Usage

	RefusedAddress *RefusedAddress
}

// RefusedAddress is an address that is not set for Host and Port, when it refused Workspace's connection
// there at At. Secret is the LLM secret whose addresses it is not one of, and the zero one for the
// workspace's internal destination.
type RefusedAddress struct {
	Workspace string
	Secret    SecretRef
	Host      string
	Port      uint16
	Address   netip.Addr
	At        time.Time
}

// Records is what one read of the ledger answers: its epoch, and its records after the one asked
// for, oldest first.
type Records struct {
	Epoch   string
	Records []Record
}

// SecretUse is how many values of a secret were put in a workspace's requests to a host in one
// minute.
type SecretUse struct {
	Workspace string
	Secret    SecretRef
	Host      string
	Minute    time.Time
	Count     int64
}

// SealFailure is a secret a workspace binds that the gateway lacks, at At, for Reason, which names
// neither the value nor the sealed bytes (mvmd ADR 0104 item 6).
type SealFailure struct {
	Workspace string
	Secret    SecretRef
	Reason    string
	At        time.Time
}

// Sink is the port of where the ledger hands each record as it is numbered: the events sink of the
// LLM usage (sluice ADR 0006), which takes the records it sends and ignores the rest.
type Sink interface {
	Hold(Record)
}

// Ledger holds, in memory, the numbered counts the host reads and then forgets (mvmd ADR 0104 item
// 10): the values put in, the secrets lacked, the addresses refused and the LLM usage. A restart of
// the gateway starts them again under a new epoch.
type Ledger struct {
	mu    sync.Mutex
	epoch string
	seq   int64
	held  []Record
	// uses counts the values put in, by minute, until the minute ends; lacked holds the secrets
	// whose seal failed to open that were recorded, until they open or no workspace binds them.
	uses   map[useKey]*SecretUse
	lacked map[Use]string
	// refused holds the refused addresses recorded in the minute from refusedSince, by destination: a
	// RefusedAddress of no Address and no At. The first one refused after that minute starts another.
	refused      map[RefusedAddress]map[netip.Addr]struct{}
	refusedSince time.Time
	// sink, when not nil, is handed each record as it is numbered.
	sink Sink
}

type useKey struct {
	Use
	host   string
	minute time.Time
}

// NewEpoch returns a new epoch for a ledger: 16 random hexadecimal digits.
func NewEpoch() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// NewLedger returns a Ledger that holds nothing under epoch, handing each record it numbers to
// sink; a nil sink is none.
func NewLedger(epoch string, sink Sink) *Ledger {
	return &Ledger{epoch: epoch, uses: map[useKey]*SecretUse{}, lacked: map[Use]string{}, refused: map[RefusedAddress]map[netip.Addr]struct{}{}, sink: sink}
}

// Epoch returns the ledger's epoch.
func (r *Ledger) Epoch() string { return r.epoch }

// Add numbers rec and holds it.
func (r *Ledger) Add(rec Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addLocked(rec)
}

func (r *Ledger) addLocked(rec Record) {
	r.seq++
	rec.Seq = r.seq
	r.held = append(r.held, rec)
	if r.sink != nil {
		r.sink.Hold(rec)
	}
	if over := len(r.held) - maxRecords; over > 0 {
		r.held = slices.Clone(r.held[over:])
	}
}

// Use counts one value of u's secret put in at now for u's workspace's request to host.
func (r *Ledger) Use(u Use, host string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := useKey{u, host, now.Truncate(time.Minute)}
	c := r.uses[k]
	if c == nil {
		c = &SecretUse{Workspace: u.Workspace, Secret: u.Secret, Host: host, Minute: k.minute}
		r.uses[k] = c
	}
	c.Count++
}

// Refuse records each of addrs as one that is not set for to's Host and Port, which refused to's
// Workspace a connection at now: once a minute, and at most maxRefused of one destination in it. A now
// before the minute under way, as of two calls that come out of order, is counted in that minute. A Host
// that is an IP address is recorded in one form, however the request wrote it.
func (r *Ledger) Refuse(to RefusedAddress, addrs []netip.Addr, now time.Time) {
	if len(addrs) == 0 {
		return
	}
	to.Address, to.At = netip.Addr{}, time.Time{}
	if a, err := netip.ParseAddr(to.Host); err == nil {
		to.Host = plain(a).String()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.refusedSince) >= time.Minute {
		r.refusedSince = now
		r.refused = map[RefusedAddress]map[netip.Addr]struct{}{}
	}
	known := r.refused[to]
	if known == nil {
		known = map[netip.Addr]struct{}{}
		r.refused[to] = known
	}
	for _, a := range addrs {
		if len(known) == maxRefused {
			return
		}
		a = plainV4(a)
		if _, ok := known[a]; ok {
			continue
		}
		known[a] = struct{}{}
		rec := to
		rec.Address, rec.At = a, now.UTC()
		r.addLocked(Record{RefusedAddress: &rec})
	}
}

// Close moves the counts of every minute that ended by now, and the LLM counts given, into the
// records, ordered by minute, workspace and secret.
func (r *Ledger) Close(now time.Time, llm []Usage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current := now.Truncate(time.Minute)
	var ended []SecretUse
	for k, c := range r.uses {
		if k.minute.Before(current) {
			ended = append(ended, *c)
			delete(r.uses, k)
		}
	}
	slices.SortFunc(ended, func(a, b SecretUse) int {
		if c := a.Minute.Compare(b.Minute); c != 0 {
			return c
		}
		for _, c := range [][2]string{{a.Workspace, b.Workspace}, {a.Secret.String(), b.Secret.String()}, {a.Host, b.Host}} {
			if c[0] != c[1] {
				if c[0] < c[1] {
					return -1
				}
				return 1
			}
		}
		return 0
	})
	for i := range ended {
		r.addLocked(Record{SecretUse: &ended[i]})
	}
	for i := range llm {
		r.addLocked(Record{LLMUsage: &llm[i]})
	}
}

// Seals records, once each, the secrets of the rules that the gateway lacks, by the workspace that
// binds each and with its reason, and forgets those that no longer lack: a secret that fails again
// later is recorded again.
func (r *Ledger) Seals(now time.Time, lacking map[Use]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.lacked {
		if _, ok := lacking[k]; !ok {
			delete(r.lacked, k)
		}
	}
	keys := make([]Use, 0, len(lacking))
	for k := range lacking {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b Use) int {
		if c := compare(a.Workspace, b.Workspace); c != 0 {
			return c
		}
		return compare(a.Secret.String(), b.Secret.String())
	})
	for _, k := range keys {
		if r.lacked[k] == lacking[k] {
			continue
		}
		r.lacked[k] = lacking[k]
		r.addLocked(Record{SealFailure: &SealFailure{Workspace: k.Workspace, Secret: k.Secret, Reason: lacking[k], At: now.UTC()}})
	}
}

func compare(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// After returns the records after seq of epoch, at most maxRecordsAnswer, and every record held
// for an epoch that is not this one's.
func (r *Ledger) After(epoch string, seq int64) Records {
	r.mu.Lock()
	defer r.mu.Unlock()
	if epoch != r.epoch {
		seq = 0
	}
	i, _ := slices.BinarySearchFunc(r.held, seq, func(rec Record, s int64) int { return int(rec.Seq - s) })
	if i < len(r.held) && r.held[i].Seq == seq {
		i++
	}
	out := slices.Clone(r.held[i:min(i+maxRecordsAnswer, len(r.held))])
	return Records{Epoch: r.epoch, Records: out}
}

// Forget drops the records up to and including seq of epoch.
func (r *Ledger) Forget(epoch string, seq int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if epoch != r.epoch {
		return
	}
	i, _ := slices.BinarySearchFunc(r.held, seq, func(rec Record, s int64) int { return int(rec.Seq - s) })
	if i < len(r.held) && r.held[i].Seq == seq {
		i++
	}
	r.held = slices.Clone(r.held[i:])
}
