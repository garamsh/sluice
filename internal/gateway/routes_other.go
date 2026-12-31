//go:build !linux

package gateway

import "net/netip"

// routedBeside returns none: the interfaces' addresses alone say the host's networks here.
func routedBeside() ([]netip.Prefix, error) { return nil, nil }
