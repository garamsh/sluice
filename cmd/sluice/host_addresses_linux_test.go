package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// answers is the status the socket at path answers a CONNECT to target with.
func answers(t *testing.T, path, target string) string {
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = fmt.Fprintf(c, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target)
	require.NoError(t, err)
	status := make([]byte, len("HTTP/1.1 000"))
	_, err = io.ReadFull(c, status)
	require.NoError(t, err)
	return strings.TrimPrefix(string(status), "HTTP/1.1 ")
}

// tunnelled is a connection through the socket at path to target, which echoes.
func tunnelled(t *testing.T, path, target string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = fmt.Fprintf(c, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target)
	require.NoError(t, err)
	const established = "HTTP/1.1 200 Connection established\r\n\r\n"
	got := make([]byte, len(established))
	_, err = io.ReadFull(c, got)
	require.NoError(t, err)
	require.Equal(t, established, string(got))
	echoes(t, c)
	return c
}

func echoes(t *testing.T, c net.Conn) {
	t.Helper()
	_, err := io.WriteString(c, "x")
	require.NoError(t, err)
	_, err = io.ReadFull(c, make([]byte, 1))
	require.NoError(t, err)
}

// tell puts networks at file as whoever tells the gateway the host's addresses does, to hold for 25 seconds.
func tell(t *testing.T, file, networks string) {
	t.Helper()
	uptime, err := os.ReadFile("/proc/uptime")
	require.NoError(t, err)
	var up float64
	_, err = fmt.Sscan(string(uptime), &up)
	require.NoError(t, err)
	wall := float64(time.Now().UnixNano())/1e9 + 25
	require.NoError(t, os.WriteFile(file+".new", fmt.Appendf(nil, `{"until":%f,"wall":%f,"networks":%s}`, up+25, wall, networks), 0o600))
	require.NoError(t, os.Rename(file+".new", file))
}

// The machine's kernel answers for a whole public network here with no interface that has an address of
// it, so to the gateway its servers are on the internet.
func TestProduct_TheAddressesOfTheHostAroundAreRefusedAndEveryOneWhileTheyAreNotTold(t *testing.T) {
	if !inNamespaces(t) {
		return
	}
	require.NoError(t, sh("ip link set lo up && ip route add local 93.184.216.0/24 dev lo"))
	const target, own, others = "93.184.216.34:443", `["93.184.216.34/32"]`, `["93.184.215.34/24"]`
	l, err := net.Listen("tcp", target)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for c, err := l.Accept(); err == nil; c, err = l.Accept() {
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	p := newProduct(t)
	file := filepath.Join(p.dir, "addresses")
	c, _ := p.command("v1", "--host-addresses-file", file)
	log, err := os.Create(filepath.Join(p.dir, "log"))
	require.NoError(t, err)
	defer func() { _ = log.Close() }()
	c.Stderr = log
	p.run(c, nil, "v1")
	logged := func(line string) {
		t.Helper()
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			said, err := os.ReadFile(log.Name())
			require.NoError(c, err)
			assert.Contains(c, string(said), line)
		}, 5*time.Second, 50*time.Millisecond)
	}
	box := p.box("tools", target)
	require.NoError(t, p.client.SetTable(t.Context(), egressapi.Table{Workspaces: []egressapi.Workspace{box}}))
	logged("egress host addresses outcome=followed file=" + file)
	assert.Equal(t, fmt.Sprint(http.StatusServiceUnavailable), answers(t, box.Socket, target), "nobody told it yet")

	tell(t, file, others)
	open := tunnelled(t, box.Socket, target)
	logged("egress host addresses outcome=found")

	tell(t, file, own)
	assert.Equal(t, fmt.Sprint(http.StatusForbidden), answers(t, box.Socket, target))
	_, err = open.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the open connection ended")

	tell(t, file, others)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, fmt.Sprint(http.StatusOK), answers(t, box.Socket, target))
	}, 5*time.Second, 50*time.Millisecond, "the host has another address again")

	require.NoError(t, os.Remove(file))
	assert.Equal(t, fmt.Sprint(http.StatusServiceUnavailable), answers(t, box.Socket, target))
}

// A computer that runs the gateway itself may move to a network its bots are connected into.
func TestProduct_AnOpenConnectionEndsWhereTheComputerJoinsItsNetwork(t *testing.T) {
	if !inNamespaces(t) {
		return
	}
	require.NoError(t, sh("ip link set lo up && ip route add local 93.184.216.0/24 dev lo"))
	const target = "93.184.216.34:443"
	l, err := net.Listen("tcp", target)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for c, err := l.Accept(); err == nil; c, err = l.Accept() {
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	p := newProduct(t)
	c, _ := p.command("v1")
	p.run(c, nil, "v1")
	box := p.box("tools", target)
	require.NoError(t, p.client.SetTable(t.Context(), egressapi.Table{Workspaces: []egressapi.Workspace{box}}))
	open := tunnelled(t, box.Socket, target)
	require.NoError(t, sh("ip addr add 93.184.215.35/24 dev lo"), "another network")
	time.Sleep(2500 * time.Millisecond)
	echoes(t, open)

	require.NoError(t, sh("ip addr add 93.184.216.35/24 dev lo"))
	_, err = open.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the open connection ended")
	assert.Equal(t, fmt.Sprint(http.StatusForbidden), answers(t, box.Socket, target))
}

func TestProduct_SaysAtItsStartWhereItFollowsNoAddressesOfAHostAround(t *testing.T) {
	p := newProduct(t)
	c, log := p.command("v1")
	p.run(c, log, "v1")
	require.NoError(t, c.Process.Signal(syscall.SIGTERM))
	require.NoError(t, c.Wait())
	assert.Contains(t, log.String(), "outcome=\"the machine's own alone\"")
}

func TestProduct_AFlagThatNamesNoFileOfAddressesIsRefused(t *testing.T) {
	c, log := newProduct(t).command("v1", "--host-addresses-file=")
	require.Error(t, c.Run())
	assert.Contains(t, log.String(), "it names no file")
}
