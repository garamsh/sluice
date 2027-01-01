package gateway

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/garamsh/sluice/internal/roots"
)

// A destination may have a CA file of its own (sluice ADR 0038). The gateway verifies the
// certificate of that destination, named by a request, against the file's roots in place of the
// host's, and every other destination's as before.

// noRoots is why a destination is refused while its CA file gave no roots yet.
const noRoots = "no CA is read yet from the file for the destination"

// DestinationKey is the key of Config.DestinationRoots for host, a name or an IP address, and port.
// An address has one key however it is written, and so has a name in any letter case, with or
// without a final dot.
func DestinationKey(host string, port uint16) string {
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// destinationRoots returns the CA file of host and port, nil when it has none.
func (g *Gateway) destinationRoots(host string, port uint16) *roots.File {
	return g.conf.DestinationRoots[DestinationKey(host, port)]
}
