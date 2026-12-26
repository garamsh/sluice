//go:build !linux

package gateway

// hungUp reports false: this OS does not tell a peer that closed from one that ended its sending
// side alone.
func hungUp(uintptr) bool { return false }
