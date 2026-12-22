package gateway_test

import (
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/ca"
	"github.com/garamsh/sluice/internal/gateway"
)

// heldPort returns a TCP port that the test holds at 127.0.0.1 until it ends, so that no other
// socket can take it at every address, and a listener at another address still can.
func heldPort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return netip.MustParseAddrPort(l.Addr().String()).Port()
}

// With no Listen and ListenLLM of its own, the gateway opens its two listeners at the table's
// address on the ports the caller gives, with IP_FREEBIND, so the address need not be the host's.
func TestNew_ListensOnTheCallersPortsAtTheTablesAddress(t *testing.T) {
	proxy, llm := heldPort(t), heldPort(t)
	g := gateway.New(wired(gateway.Config{Authorities: ca.NewStore(t.TempDir()), ProxyPort: proxy, LLMPort: llm}))
	t.Cleanup(func() { _ = g.Close() })

	tab := table("example.com")
	require.NoError(t, g.SetTable(tab))

	for _, p := range []uint16{proxy, llm} {
		_, err := gateway.ListenFreebind(netip.AddrPortFrom(tab.Listen, p))
		assert.ErrorIs(t, err, syscall.EADDRINUSE, "the gateway holds %s port %d", tab.Listen, p)
	}
}
