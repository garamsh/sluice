package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/sealed"
)

// This file starts sluice as a product on a PC does (sluice ADR 0027): a process of its own, its
// folder in the product's, its table over the control socket.

// sluiceEnv has a run of this test binary be sluice, with the arguments it is given, and roleEnv one
// of roles.
const (
	sluiceEnv = "SLUICE_TEST_BE_SLUICE"
	roleEnv   = "SLUICE_TEST_ROLE"
)

// roles are what a run of this test binary may be beside sluice, by name: the processes a test puts
// in namespaces of their own.
var roles = map[string]func() error{}

func TestMain(m *testing.M) {
	if role, ok := roles[os.Getenv(roleEnv)]; ok {
		if err := role(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if os.Getenv(sluiceEnv) != "" {
		version = os.Getenv(sluiceEnv)
		main()
		return
	}
	os.Exit(m.Run())
}

// product is a product that runs sluice in a folder of its own.
type product struct {
	t      *testing.T
	dir    string
	client *egressapi.Client
	// instance is that of the sluice it started last.
	instance string
}

func newProduct(t *testing.T) *product {
	// Short enough for a socket's path, which a test's own TempDir may not be.
	dir, err := os.MkdirTemp("", "slp")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, os.Mkdir(filepath.Join(dir, "keys"), 0o700))
	return &product{t: t, dir: dir, client: egressapi.NewClient(filepath.Join(dir, "control.sock"))}
}

// command returns sluice of the release version and an instance of its own, not started, with what it
// logs.
func (p *product) command(version string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	p.instance = rand.Text()
	c := exec.Command(os.Args[0], append([]string{"--instance", p.instance, "--control", filepath.Join(p.dir, "control.sock"),
		"--state", filepath.Join(p.dir, "state"), "--keys", filepath.Join(p.dir, "keys"), "--create-key"}, args...)...)
	c.Env = []string{sluiceEnv + "=" + version}
	log := &bytes.Buffer{}
	c.Stderr = log
	return c, log
}

// start starts sluice of the release version and waits until the health is this one's.
func (p *product) start(version string, args ...string) *exec.Cmd {
	p.t.Helper()
	c, log := p.command(version, args...)
	p.run(c, log, version)
	return c
}

// run starts c, sluice of the release version which logs to log, and waits until the health is the one
// of the sluice this product started last.
func (p *product) run(c *exec.Cmd, log *bytes.Buffer, version string) {
	p.t.Helper()
	require.NoError(p.t, c.Start())
	p.t.Cleanup(func() {
		_ = c.Process.Kill()
		_ = c.Wait()
		if p.t.Failed() {
			p.t.Logf("sluice %s logged:\n%s", version, log)
		}
	})
	require.Eventually(p.t, func() bool {
		h, err := p.health()
		return err == nil && h.Instance == p.instance && h.Version == version
	}, 30*time.Second, 10*time.Millisecond, "sluice answers its health")
}

func (p *product) health() (egressapi.Health, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return p.client.Health(ctx)
}

// box makes the directory of the box id, and returns its workspace, whose one socket is in it.
func (p *product) box(id string, hosts ...string) egressapi.Workspace {
	dir := filepath.Join(p.dir, "boxes", id)
	require.NoError(p.t, os.MkdirAll(dir, 0o700))
	return egressapi.Workspace{ID: id, Socket: filepath.Join(dir, "gateway.sock"), Hosts: hosts}
}

// table returns a table of one box that binds a secret, sealed to the key sluice answers.
func (p *product) table() egressapi.Table {
	p.t.Helper()
	keys, err := p.client.Keys(p.t.Context())
	require.NoError(p.t, err)
	require.Len(p.t, keys, 1)
	ref := egressapi.SecretRef{Caller: "body", Name: "git"}
	s := egressapi.Secret{SecretRef: ref, Hosts: []string{"api.example.com"}, KeyID: keys[0].ID}
	info, err := s.Fields().Info(sealed.ValueLabel)
	require.NoError(p.t, err)
	s.Sealed, err = sealed.Seal(keys[0].PublicKey, info, []byte("the-value"))
	require.NoError(p.t, err)
	w := p.box("tools", "api.example.com")
	w.Bindings = []egressapi.Binding{{Placeholder: "PLACEHOLDER_git", Secret: ref}}
	return egressapi.Table{Workspaces: []egressapi.Workspace{w}, Secrets: []egressapi.Secret{s}}
}

// refusal is the status the socket at path answers a CONNECT to a host no box may reach with.
func refusal(t *testing.T, path string) int {
	t.Helper()
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = io.WriteString(c, "CONNECT other.example.com:443 HTTP/1.1\r\nHost: other.example.com:443\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	return resp.StatusCode
}

func TestProduct_AKilledSluiceStartedAgainTakesTheSameTableAndKeepsItsKeyAndCA(t *testing.T) {
	p := newProduct(t)
	first := p.start("v1")
	h, err := p.health()
	require.NoError(t, err)
	assert.Equal(t, egressapi.Health{Version: "v1", Instance: p.instance}, h, "ready for a table, and holding none")
	table := p.table()
	require.NoError(t, p.client.SetTable(t.Context(), table))
	socket := table.Workspaces[0].Socket
	assert.Equal(t, http.StatusForbidden, refusal(t, socket), "the box's door is open once the table is set")
	ca, err := p.client.Authority(t.Context(), "tools")
	require.NoError(t, err)

	require.NoError(t, first.Process.Kill())
	_ = first.Wait()
	_, err = net.Dial("unix", socket)
	require.Error(t, err, "with no sluice the box reaches nothing")

	p.start("v1")
	h, err = p.health()
	require.NoError(t, err)
	assert.Equal(t, egressapi.Health{Version: "v1", Instance: p.instance}, h, "a sluice started again holds no table")
	_, err = net.Dial("unix", socket)
	require.Error(t, err, "and serves no box until it is given one")
	require.NoError(t, p.client.SetTable(t.Context(), table), "the table as it was sealed before")
	assert.Equal(t, http.StatusForbidden, refusal(t, socket), "at the same path")
	again, err := p.client.Authority(t.Context(), "tools")
	require.NoError(t, err)
	assert.Equal(t, ca, again, "the box goes on trusting the CA it was given")
	records, err := p.client.Records(t.Context(), "", 0)
	require.NoError(t, err)
	assert.Empty(t, records.Records, "no secret is lacked: the key is the one the value was sealed to")
}

func TestProduct_ASluiceStartedPlainlyIsRefusedWhereOneReplacedTheOthers(t *testing.T) {
	p := newProduct(t)
	p.start("v1", "--replace")
	first := p.instance
	require.NoError(t, p.client.SetTable(t.Context(), p.table()))

	second, log := p.command("v2")
	err := second.Run()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, 1, exit.ExitCode())
	assert.Contains(t, log.String(), "another sluice has the state directory alone")
	h, err := p.health()
	require.NoError(t, err)
	assert.Equal(t, egressapi.Health{Version: "v1", Instance: first, Revision: 1, Table: true, Workspaces: 1}, h, "the first keeps its control socket and its table")
}

func TestProduct_ReplaceEndsTheSluiceThatRunsAndTakesItsPlace(t *testing.T) {
	p := newProduct(t)
	first := p.start("v1")
	table := p.table()
	require.NoError(t, p.client.SetTable(t.Context(), table))

	p.start("v2", "--replace")
	assert.NoError(t, first.Wait(), "the first ended by itself")
	require.NoError(t, p.client.SetTable(t.Context(), table))
	assert.Equal(t, http.StatusForbidden, refusal(t, table.Workspaces[0].Socket))
}

func TestProduct_ReplaceKillsASluiceThatHangs(t *testing.T) {
	p := newProduct(t)
	first := p.start("v1")
	require.NoError(t, first.Process.Signal(syscall.SIGSTOP))
	// The signal is sent, and the process may still answer until it has stopped.
	var status syscall.WaitStatus
	_, err := syscall.Wait4(first.Process.Pid, &status, syscall.WUNTRACED, nil)
	require.NoError(t, err)
	require.True(t, status.Stopped())
	_, err = p.health()
	require.Error(t, err, "a sluice that hangs answers no health")

	p.start("v2", "--replace")
}

// Two generations of a caller's sluice, each with a control socket of its own, share the CAs while
// the caller moves from the one to the other.
func TestProduct_TwoSluicesStartedPlainlyShareAStateDirectory(t *testing.T) {
	p := newProduct(t)
	p.start("v1")
	require.NoError(t, p.client.SetTable(t.Context(), p.table()))
	first := p.instance

	next := &product{t: t, dir: p.dir, client: egressapi.NewClient(filepath.Join(p.dir, "next.sock"))}
	next.start("v2", "--control", filepath.Join(p.dir, "next.sock"))
	h, err := p.health()
	require.NoError(t, err)
	assert.Equal(t, egressapi.Health{Version: "v1", Instance: first, Revision: 1, Table: true, Workspaces: 1}, h, "the first goes on")
}

// The sluice that is replaced is of the same release and answers until it is ended, so a table that
// named no instance could be taken by it and lost.
func TestProduct_ATableSetWhileASluiceIsReplacedIsTheNewOnes(t *testing.T) {
	p := newProduct(t)
	first := p.start("v1")
	old := p.instance
	table := p.table()
	require.NoError(t, p.client.SetTable(t.Context(), table))

	next, _ := p.command("v1", "--replace")
	table.Instance = p.instance
	err := p.client.SetTable(t.Context(), table)
	var e *egressapi.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, http.StatusConflict, e.Status, "the old one refuses the table of the one to come")
	h, err := p.health()
	require.NoError(t, err)
	assert.Equal(t, egressapi.Health{Version: "v1", Instance: old, Revision: 1, Table: true, Workspaces: 1}, h, "and keeps its own")

	require.NoError(t, next.Start())
	t.Cleanup(func() { _ = next.Process.Kill(); _ = next.Wait() })
	require.Eventually(t, func() bool { return p.client.SetTable(t.Context(), table) == nil }, 30*time.Second, time.Millisecond)
	assert.NoError(t, first.Wait())
	h, err = p.health()
	require.NoError(t, err)
	assert.Equal(t, egressapi.Health{Version: "v1", Instance: p.instance, Revision: 1, Table: true, Workspaces: 1}, h, "the table that was taken is held")
}

func TestProduct_NoBoxesNameLeadsToThePrivateKeysOrTheCAs(t *testing.T) {
	p := newProduct(t)
	p.start("v1", "--replace")
	var boxes []egressapi.Workspace
	for _, id := range []string{"keys", "state", "boxes", "control"} {
		boxes = append(boxes, p.box(id))
	}
	require.NoError(t, p.client.SetTable(t.Context(), egressapi.Table{Workspaces: boxes}))
	for _, b := range boxes {
		held, err := os.ReadDir(filepath.Dir(b.Socket))
		require.NoError(t, err)
		require.Len(t, held, 1, "the directory of the box %s", b.ID)
		assert.Equal(t, "gateway.sock", held[0].Name())
	}

	for _, dir := range []string{"keys", "state", "."} {
		w := egressapi.Workspace{ID: "tools", Socket: filepath.Join(p.dir, dir, "gateway.sock")}
		err := p.client.SetTable(t.Context(), egressapi.Table{Workspaces: []egressapi.Workspace{w}})
		var e *egressapi.Error
		require.ErrorAs(t, err, &e, dir)
		assert.Equal(t, http.StatusBadRequest, e.Status, dir)
	}
}

// unlockable leaves p's state directory with something at the lock's place that is no file to lock.
func (p *product) unlockable() {
	require.NoError(p.t, os.MkdirAll(filepath.Join(p.dir, "state", ".sluice.lock"), 0o700))
}

func TestProduct_ReplaceIsAnErrorWhereTheStateDirectoryCannotBeLocked(t *testing.T) {
	p := newProduct(t)
	p.unlockable()
	c, log := p.command("v1", "--replace")
	require.NoError(t, c.Start())
	ended := make(chan error, 1)
	go func() { ended <- c.Wait() }()
	select {
	case err := <-ended:
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		assert.Equal(t, 1, exit.ExitCode())
		assert.Contains(t, log.String(), "take the state directory")
	case <-time.After(30 * time.Second):
		_ = c.Process.Kill()
		<-ended
		t.Fatalf("it runs, and ended no other:\n%s", log)
	}
}

func TestProduct_ASluiceStartedPlainlyRunsWhereTheStateDirectoryCannotBeLocked(t *testing.T) {
	p := newProduct(t)
	p.unlockable()
	c, log := p.command("v1")
	p.run(c, log, "v1")
	require.NoError(t, p.client.SetTable(t.Context(), p.table()))
	require.NoError(t, c.Process.Signal(syscall.SIGTERM))
	require.NoError(t, c.Wait())
	assert.Contains(t, log.String(), "cannot lock its state directory")
}

// A start that a product gives up while a sluice that hangs is being ended must not end the next one.
func TestProduct_AStartThatIsGivenUpEndsAtOnce(t *testing.T) {
	p := newProduct(t)
	first := p.start("v1")
	require.NoError(t, first.Process.Signal(syscall.SIGSTOP))
	c, _ := p.command("v1", "--replace")
	require.NoError(t, c.Start())
	time.Sleep(500 * time.Millisecond)
	require.NoError(t, c.Process.Signal(syscall.SIGTERM))
	ended := make(chan error, 1)
	go func() { ended <- c.Wait() }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		_ = c.Process.Kill()
		<-ended
		t.Fatal("it waits on, to end whoever has the directory next")
	}
	assert.NoError(t, first.Process.Signal(syscall.Signal(0)), "the one that hangs was not killed yet")
}
