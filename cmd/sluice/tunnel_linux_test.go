package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// The test in this file runs sluice for a virtual machine, by the firewall the guide gives, and has a
// program there that knows no proxy talk to a database at a private address.

const (
	databaseHost = "db.example.com"
	// databaseAddr is a private address outside, and databasePorts the ports that answer there and at
	// outsideAddr.
	databaseAddr = "10.1.2.3"
	machineAddr  = "10.88.0.5"
	// resolver is a server of the machine's own choice, whose queries the firewall sends to sluice.
	resolver = "9.9.9.9:53"
)

var databasePorts = []string{"5432", "5433", "5434"}

func init() {
	roles["database"] = beDatabase
	roles["machine"] = beMachine
}

const setTunnelHost = `set -e
mount --make-rprivate /
mount --bind "$DIR/hosts" /etc/hosts
if [ -e /etc/nsswitch.conf ]; then mount --bind "$DIR/nsswitch.conf" /etc/nsswitch.conf; fi
ip link set lo up
ip link add ws type veth peer name eth0 netns "$MACHINE"
ip link add net type veth peer name eth0 netns "$DATABASE"
ip addr add 10.88.0.1/16 dev ws
ip link set ws up
ip addr add 10.9.0.1/30 dev net
ip link set net up
ip route add ` + databaseAddr + `/32 via 10.9.0.2
ip route add ` + outsideAddr + `/32 via 10.9.0.2
echo 1 > /proc/sys/net/ipv4/ip_forward
nft -f "$DIR/rules"`

const setDatabase = `set -e
ip link set lo up
ip addr add 10.9.0.2/30 dev eth0
ip addr add ` + databaseAddr + `/32 dev lo
ip addr add ` + outsideAddr + `/32 dev lo
ip link set eth0 up
ip route add default via 10.9.0.1`

const setMachine = `set -e
ip addr add ` + machineAddr + `/16 dev eth0
ip link set eth0 up
ip route add default via 10.88.0.1`

// linked reads the line of the input that says the process's link is there, runs script and returns
// the rest of the input.
func linked(script string) (*bufio.Reader, error) {
	in := bufio.NewReader(os.Stdin)
	if _, err := in.ReadString('\n'); err != nil {
		return nil, err
	}
	return in, sh(script)
}

// beDatabase answers at each of databasePorts, of both its addresses: it speaks first, as many
// databases do, and then sends back each line it reads.
func beDatabase() error {
	in, err := linked(setDatabase)
	if err != nil {
		return err
	}
	for _, port := range databasePorts {
		l, err := net.Listen("tcp4", "0.0.0.0:"+port)
		if err != nil {
			return err
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = c.Close() }()
					_, _ = fmt.Fprintf(c, "database at %s\n", c.LocalAddr())
					_, _ = io.Copy(c, c)
				}()
			}
		}()
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, in)
	return nil
}

func beMachine() error {
	in, err := linked(setMachine)
	if err != nil {
		return err
	}
	return obey(in)
}

func (t try) talk() (answer, error) {
	d := net.Dialer{Timeout: 10 * time.Second, Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, resolver)
	}}}
	c, err := d.Dial("tcp4", t.Addr)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return answer{}, err
	}
	r := bufio.NewReader(c)
	first, err := r.ReadString('\n')
	if err != nil {
		return answer{}, err
	}
	if _, err := io.WriteString(c, t.Line+"\n"); err != nil {
		return answer{}, err
	}
	second, err := r.ReadString('\n')
	return answer{Body: first + second}, err
}

// guideRules returns the nftables rules the guide gives for the transparent listeners.
func guideRules(t *testing.T) string {
	b, err := os.ReadFile("../../docs/operations/egress-gateway.md")
	require.NoError(t, err)
	_, after, ok := strings.Cut(string(b), "## Give a workspace the internet")
	require.True(t, ok)
	_, after, ok = strings.Cut(after, "```\n")
	require.True(t, ok)
	rules, _, ok := strings.Cut(after, "```")
	require.True(t, ok)
	require.Contains(t, rules, "table ip egress {")
	return rules
}

func TestSluice_AProgramThatKnowsNoProxyTalksToItsDatabaseAndToNothingElse(t *testing.T) {
	if !inNamespaces(t) {
		return
	}
	if _, err := exec.LookPath("nft"); err != nil {
		if os.Getenv(namespacesRequired) == "1" {
			t.Fatalf("the host has no nft: %v", err)
		}
		t.Skipf("the host has no nft: %v", err)
	}
	p := newProduct(t)
	for name, content := range map[string]string{"hosts": databaseAddr + " " + databaseHost + "\n", "nsswitch.conf": "hosts: files\n", "rules": guideRules(t)} {
		require.NoError(t, os.WriteFile(filepath.Join(p.dir, name), []byte(content), 0o600))
	}
	database := startChild(t, "database", syscall.CLONE_NEWNET)
	// Its mounts are its own, so it does not read the hosts file sluice looks the name up in.
	machine := startChild(t, "machine", syscall.CLONE_NEWNET|syscall.CLONE_NEWNS)
	require.NoError(t, sh(setTunnelHost, "DIR="+p.dir, fmt.Sprintf("DATABASE=%d", database.cmd.Process.Pid), fmt.Sprintf("MACHINE=%d", machine.cmd.Process.Pid)))
	for _, c := range []*child{database, machine} {
		_, err := io.WriteString(c.in, "\n")
		require.NoError(t, err)
		c.ready()
	}

	c, log := p.command("v1", "--transparent-dns-port", "5353", "--transparent-http-port", "8080", "--transparent-tls-port", "8443", "--transparent-tcp-port", "9000")
	c.Env = append(c.Env, "GODEBUG=netdns=go")
	p.run(c, log, "v1")
	byName, byAddress := databaseHost+":5432", databaseAddr+":5433"
	table := egressapi.Table{Instance: p.instance, Listen: netip.MustParseAddr("10.88.0.1"), WorkspacePrefixes: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16")},
		Workspaces: []egressapi.Workspace{{ID: "machine", Source: netip.MustParseAddr(machineAddr), Hosts: []string{byName, byAddress}, Internal: []string{byName, byAddress}}}}
	require.NoError(t, p.client.SetTable(t.Context(), table))

	talk := func(addr string) answer { return machine.try(try{Do: "talk", Addr: addr, Line: "select 1"}) }
	assert.NotEmpty(t, talk(databaseAddr+":5432").Err, "the address of a name it has not looked up")
	assert.Equal(t, answer{Body: "database at " + databaseAddr + ":5432\nselect 1\n"}, talk(byName), "by its name")
	assert.Equal(t, answer{Body: "database at " + databaseAddr + ":5433\nselect 1\n"}, talk(byAddress), "by its address")
	for what, addr := range map[string]string{
		"another port of the database's": databaseAddr + ":5434",
		"a public address no host names": outsideAddr + ":5432",
		"a name no host names":           "other.example.com:5432",
		"the listener itself":            "10.88.0.1:9000",
	} {
		a := talk(addr)
		assert.NotEmpty(t, a.Err, what)
		assert.Empty(t, a.Body, what)
	}

	table.Workspaces[0].Internal = nil
	require.NoError(t, p.client.SetTable(t.Context(), table))
	for _, addr := range []string{byName, byAddress} {
		assert.NotEmpty(t, talk(addr).Err, "%s, no longer internal", addr)
	}
}
