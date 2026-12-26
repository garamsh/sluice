package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"hash/maphash"
	"slices"
	"unicode/utf8"
)

// errAmbiguous is a body, or an object in it the gateway reads, that holds a key twice, or a key
// that is one of those the gateway reads under case folding alone. encoding/json matches a field's
// name without case and takes the last match, while a model API reads the exact key, so such a body
// would pass the check with one model and run another.
var errAmbiguous = errors.New("the body holds a key the gateway reads more than once or under another case")

// cursor reads a JSON text in place, from its start to its end. The text is valid JSON: the methods
// check no syntax. A value they return is a part of the text.
type cursor struct {
	b  []byte
	at int
	// keys are where the keys of the objects under way start, the innermost object's last.
	keys []uint32
}

// next returns the first byte of what comes next, and 0 at the end.
func (c *cursor) next() byte {
	for ; c.at < len(c.b); c.at++ {
		switch b := c.b[c.at]; b {
		case ' ', '\t', '\r', '\n':
		default:
			return b
		}
	}
	return 0
}

// value returns the next value as it is written.
func (c *cursor) value() []byte {
	first := c.next()
	start := c.at
	switch first {
	case '"':
		c.str()
	case '{', '[':
		for depth := 0; ; {
			switch c.b[c.at] {
			case '"':
				c.str()
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
			c.at++
			if depth == 0 {
				break
			}
		}
	default:
		for c.at < len(c.b) && !bytes.ContainsRune([]byte(",]} \t\r\n"), rune(c.b[c.at])) {
			c.at++
		}
	}
	return c.b[start:c.at]
}

// str passes over the string c is at.
func (c *cursor) str() {
	for c.at++; c.b[c.at] != '"'; c.at++ {
		if c.b[c.at] == '\\' {
			c.at++
		}
	}
	c.at++
}

// more reports whether the list or the object c is in, which ends with end, holds another element or
// member, and moves to it, or past end. c is at its opening bracket, or after an element of it.
func (c *cursor) more(end byte) bool {
	if c.next() != end {
		c.at++
		if c.next() != end {
			return true
		}
	}
	c.at++
	return false
}

// fewKeys is how many keys of an object are compared one by one.
const fewKeys = 8

// members reads the members of one object, whose keys start at first in its cursor's keys.
type members struct {
	c     *cursor
	first int
	// index finds a key by its hash once the object has more than fewKeys: 1 above the key's place in
	// the text, and 0 where there is none.
	index []uint32
}

// object returns the members of the object c is at the opening brace of.
func (c *cursor) object() members { return members{c: c, first: len(c.keys)} }

// next moves to the next member's value, which the caller reads, and returns its key, and false
// after the last. A key the object held before, or that is one of exact under case folding and not
// as it is written, is errAmbiguous.
func (m *members) next(exact []string) (key []byte, ok bool, err error) {
	c := m.c
	if !c.more('}') {
		c.keys = c.keys[:m.first]
		return nil, false, nil
	}
	start := uint32(c.at)
	key = keyOf(c.value())
	if m.holds(start, key) || foldsTo(key, exact) {
		return nil, false, errAmbiguous
	}
	c.next()
	c.at++ // the colon
	return key, true, nil
}

// holds reports whether the object held key before, and else holds it from now on, by its start.
func (m *members) holds(start uint32, key []byte) bool {
	c := m.c
	c.keys = append(c.keys, start)
	keys := c.keys[m.first:]
	n := len(keys)
	if n <= fewKeys {
		return slices.ContainsFunc(keys[:n-1], func(s uint32) bool { return bytes.Equal(c.keyAt(s), key) })
	}
	if 2*n > len(m.index) {
		m.index = make([]uint32, 4*n)
		for _, s := range keys[:n-1] {
			m.put(s, c.keyAt(s))
		}
	}
	return m.put(start, key)
}

var keySeed = maphash.MakeSeed()

// put adds key, which starts at start, to the index, or returns true when the index has it.
func (m *members) put(start uint32, key []byte) bool {
	size := uint64(len(m.index))
	i := maphash.Bytes(keySeed, key) % size
	for ; m.index[i] != 0; i = (i + 1) % size {
		if bytes.Equal(m.c.keyAt(m.index[i]-1), key) {
			return true
		}
	}
	m.index[i] = start + 1
	return false
}

// keyAt returns the key that starts at start.
func (c *cursor) keyAt(start uint32) []byte {
	return keyOf((&cursor{b: c.b, at: int(start)}).value())
}

// keyOf returns the key v is written as.
func keyOf(v []byte) []byte {
	key, _ := textOf(v)
	return key
}

// textOf returns the text of the JSON string v is, and false for any other value, null and none
// included.
func textOf(v []byte) ([]byte, bool) {
	if len(v) == 0 || v[0] != '"' {
		return nil, false
	}
	if in := v[1 : len(v)-1]; bytes.IndexByte(in, '\\') < 0 && utf8.Valid(in) {
		return in, true
	}
	var s string
	if json.Unmarshal(v, &s) != nil {
		return nil, false
	}
	return []byte(s), true
}

// foldsTo reports whether key is one of exact under case folding and not as it is written.
func foldsTo(key []byte, exact []string) bool {
	return slices.ContainsFunc(exact, func(k string) bool { return string(key) != k && bytes.EqualFold(key, []byte(k)) })
}

// fieldsOf returns the values of the members of v, a JSON value, whose keys are among exact, or nil
// when v is not an object. An ambiguous key is errAmbiguous.
func fieldsOf(v []byte, exact ...string) (map[string][]byte, error) {
	c := &cursor{b: v}
	if c.next() != '{' {
		return nil, nil
	}
	fields := map[string][]byte{}
	for m := c.object(); ; {
		key, ok, err := m.next(exact)
		if err != nil {
			return nil, err
		}
		if !ok {
			return fields, nil
		}
		v := c.value()
		if slices.Contains(exact, string(key)) {
			fields[string(key)] = v
		}
	}
}
