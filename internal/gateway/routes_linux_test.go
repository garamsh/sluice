package gateway_test

import (
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

// besides are the networks of a host whose address came from a DHCPv6 server, with no network in it.
const besides = `set -e
ip link add net type veth peer name peer
ip link set net up
ip link set peer up
ip addr add 2606:2800:220:1::5/128 dev net nodad
ip route add 2606:2800:220:1::/64 dev net proto ra
ip route add 2606:2800:220:2::/64 dev net proto kernel table 477
ip route add 2606:2800:220:3::/64 dev net proto static
ip route add 2606:2800:220:4::/64 via 2606:2800:220:1::1 dev net proto ra
ip route add blackhole 2606:2800:220:5::/64 proto ra
ip route add 2606:2800:220:6::/64 proto ra nexthop via 2606:2800:220:1::1 dev net nexthop via 2606:2800:220:1::2 dev net
ip addr add 2606:2800:220:8::1 peer 2606:2800:220:8::2 dev net nodad
ip route add default via 2606:2800:220:1::1 dev net proto ra`

func TestDefaultHostAddrs_HasTheNetworksThatARouteAloneNames(t *testing.T) {
	if !inNamespaces(t, besides) {
		return
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-c", besides).CombinedOutput()
	require.NoError(t, err, "%s", out)
	own, err := gateway.DefaultHostAddrs()
	require.NoError(t, err)
	routed := map[string]bool{}
	for _, p := range own {
		if s := p.String(); strings.HasPrefix(s, "2606:") || p.Bits() == 0 {
			routed[s] = true
		}
	}
	assert.Equal(t, map[string]bool{"2606:2800:220:1::5/128": true, "2606:2800:220:1::/64": true, "2606:2800:220:2::/64": true, "2606:2800:220:8::1/128": true}, routed)
}

// While the routes are not known, a neighbour of the host's is not told from a server far away.
func TestNew_MakesNoConnectionWhileTheHostsRoutesCannotBeRead(t *testing.T) {
	const host = "api.example.com"
	f := newFixtureIn(t, t.TempDir(), func(c *gateway.Config) { c.HostAddrs = gateway.DefaultHostAddrs })
	f.resolvesTo(host, publicAddr)
	require.NoError(t, f.gw.SetTable(table(host)))
	resp, _, _ := f.send(connectTo(host + ":443"))
	require.Equal(t, 200, resp.StatusCode, "control: they are read")
	t.Cleanup(gateway.FailRoutes(errors.New("the kernel does not say")))
	resp, _, _ = f.send(connectTo(host + ":443"))
	assert.NotEqual(t, 200, resp.StatusCode)
}
