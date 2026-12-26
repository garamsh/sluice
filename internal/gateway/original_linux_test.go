package gateway_test

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

// inNamespace is set in the process TestDefaultOriginalDst runs itself as, in namespaces of its own.
const inNamespace = "SLUICE_TEST_IN_NAMESPACE"

// redirectRequired, set to 1, makes the test fail where it would be skipped, as CI sets it so that its
// pass says the test ran.
const redirectRequired = "SLUICE_TEST_REDIRECT_REQUIRED"

// redirects are the network of that process: a public address on the loopback interface, whose port
// 5432 the firewall redirects to 9000, as a host's firewall redirects a workspace's connections.
const redirects = `set -e
ip link set lo up
ip addr add 93.184.215.14/32 dev lo
nft add table ip t
nft add chain ip t out '{ type nat hook output priority -100; }'
nft add rule ip t out tcp dport 5432 redirect to :9000`

// The kernel, and not a fake, answers where a redirected connection was going. It needs no root: the
// test makes a user and a network namespace, and is skipped where the host allows neither or lacks
// ip or nft.
func TestDefaultOriginalDst_IsWhereTheFirewallRedirectedTheConnectionFrom(t *testing.T) {
	if os.Getenv(inNamespace) == "" {
		skip := t.Skipf
		if os.Getenv(redirectRequired) == "1" {
			skip = t.Fatalf
		}
		for _, tool := range []string{"ip", "nft"} {
			if _, err := exec.LookPath(tool); err != nil {
				skip("the host has no %s: %v", tool, err)
			}
		}
		spawn := func(name string, args ...string) *exec.Cmd {
			cmd := exec.CommandContext(t.Context(), name, args...)
			cmd.Env = append(os.Environ(), inNamespace+"=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
				UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
			return cmd
		}
		if out, err := spawn("sh", "-c", redirects).CombinedOutput(); err != nil {
			skip("the host lets no user redirect in a namespace of its own: %v: %s", err, out)
		}
		out, err := spawn(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v").CombinedOutput()
		require.NoError(t, err, "%s", out)
		require.Contains(t, string(out), "--- PASS: "+t.Name(), "the test ran in its namespace")
		return
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-c", redirects).CombinedOutput()
	require.NoError(t, err, "%s", out)
	l, err := net.Listen("tcp4", "0.0.0.0:9000")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	for to, want := range map[string]string{
		"93.184.215.14:5432": "93.184.215.14:5432",
		"93.184.215.14:9000": "93.184.215.14:9000", // redirected by nothing: its own address
	} {
		c, err := net.DialTimeout("tcp4", to, 5*time.Second)
		require.NoError(t, err)
		in, err := l.Accept()
		require.NoError(t, err)
		got, err := gateway.DefaultOriginalDst(in)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort(want), got)
		assert.True(t, strings.HasSuffix(in.LocalAddr().String(), ":9000"), "control: the gateway sees the port it listens on")
		_, _ = c.Close(), in.Close()
	}

	a, b := net.Pipe()
	defer func() { _, _ = a.Close(), b.Close() }()
	_, err = gateway.DefaultOriginalDst(a)
	assert.Error(t, err, "a connection that is not TCP has none")
}
