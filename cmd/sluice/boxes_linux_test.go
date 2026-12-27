package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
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
	"github.com/garamsh/sluice/sealed"
)

// The test in this file runs sluice as a product does, with two boxes and the network outside as
// processes in kernel namespaces of their own, and has each box try to get out by what it was given.

// namespacesRequired, set to 1, makes a test fail where the host lets no user make namespaces, as CI
// sets it so that its pass says the test ran.
const namespacesRequired = "SLUICE_TEST_REDIRECT_REQUIRED"

const (
	// outsideAddr is where the model API and the tool server are, a public address.
	outsideAddr = "93.184.215.14"
	modelHost   = "model.example.com"
	toolsHost   = "tools.example.com"

	brainKey         = "test-key-the-brain-holds"
	toolsSecret      = "test-secret-sluice-holds"
	toolsPlaceholder = "PLACEHOLDER_tools"
)

func init() {
	roles["outside"] = beOutside
	roles["box"] = beBox
}

// setHost gives sluice's network a link to the network outside, and the two names an address there, in
// the hosts file and by no resolver of the machine's.
const setHost = `set -e
mount --make-rprivate /
mount --bind "$DIR/hosts" /etc/hosts
if [ -e /etc/nsswitch.conf ]; then mount --bind "$DIR/nsswitch.conf" /etc/nsswitch.conf; fi
ip link set lo up
ip link add net type veth peer name eth0 netns "$OUTSIDE"
ip addr add 10.9.0.1/30 dev net
ip link set net up
ip route add ` + outsideAddr + `/32 via 10.9.0.2`

const setOutside = `set -e
ip link set lo up
ip addr add 10.9.0.2/30 dev eth0
ip addr add ` + outsideAddr + `/32 dev lo
ip link set eth0 up`

// setBox leaves of the product's folder only the box's own directory, read-only, at view, and shows no
// process but the box's: what is left to it is what a launcher gives a box.
const setBox = `set -e
mount --make-rprivate /
mount --bind "$DIR/sluice/boxes/$BOX" "$DIR/view"
mount -o remount,bind,ro "$DIR/view"
mount -t tmpfs none "$DIR/sluice"
mount -t proc proc /proc`

func sh(script string, env ...string) error {
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// beOutside is the network outside: at outsideAddr, over TLS, a server that answers each request with
// the headers it received, and at realtimePath speaks a WebSocket.
func beOutside() error {
	in := bufio.NewReader(os.Stdin)
	if _, err := in.ReadString('\n'); err != nil { // its link is there
		return err
	}
	if err := sh(setOutside); err != nil {
		return err
	}
	l, err := net.Listen("tcp4", outsideAddr+":443")
	if err != nil {
		return err
	}
	dir := os.Getenv("DIR")
	go func() {
		_ = http.ServeTLS(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == realtimePath {
				beRealtime(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(r.Header)
		}), filepath.Join(dir, "outside.pem"), filepath.Join(dir, "outside-key.pem"))
	}()
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, in)
	return nil
}

// try is one thing a box is told to do, and its answer the box's line.
type try struct {
	// Do is "https" or "http", a request to URL through Socket with Header; "dial", a connection to
	// Addr of Network; "talk", one that reads the line its other end sends first, sends it Line and
	// answers with both lines it read, a name in Addr looked up at resolver; or "remove", of Path.
	Do                  string
	URL, Socket         string
	Header              http.Header
	Network, Addr, Path string
	Line                string
}

type answer struct {
	Err    string
	Status int
	Body   string
}

// beBox does what each line of its input says, inside a box.
func beBox() error {
	if err := sh(setBox); err != nil {
		return err
	}
	return obey(os.Stdin)
}

// obey does what each line of r says.
func obey(r io.Reader) error {
	fmt.Println("ready")
	in := json.NewDecoder(r)
	for {
		var t try
		if err := in.Decode(&t); err != nil {
			return nil //nolint:nilerr // its input ended
		}
		a, err := t.run()
		if err != nil {
			a.Err = err.Error()
		}
		if err := json.NewEncoder(os.Stdout).Encode(a); err != nil {
			return err
		}
	}
}

func (t try) run() (answer, error) {
	switch t.Do {
	case "dial":
		c, err := net.DialTimeout(t.Network, t.Addr, 5*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return answer{}, err
	case "talk":
		return t.talk()
	case "remove":
		return answer{}, os.Remove(t.Path)
	}
	root, err := os.ReadFile(filepath.Join(os.Getenv("DIR"), "root.pem"))
	if err != nil {
		return answer{}, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(root)
	tr := &http.Transport{
		DisableKeepAlives: true,
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"}),
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", t.Socket)
		},
	}
	req, err := http.NewRequest(http.MethodGet, t.URL, nil)
	if err != nil {
		return answer{}, err
	}
	req.Header = t.Header
	resp, err := (&http.Client{Timeout: 20 * time.Second, Transport: tr}).Do(req)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return answer{Status: resp.StatusCode, Body: string(b)}, err
}

// child is a process in namespaces of its own, with its input and output.
type child struct {
	t    *testing.T
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
	errs *bytes.Buffer
}

func startChild(t *testing.T, role string, flags uintptr, env ...string) *child {
	t.Helper()
	c := &child{t: t, cmd: exec.Command(os.Args[0]), errs: &bytes.Buffer{}}
	c.cmd.Env = append(append(os.Environ(), roleEnv+"="+role), env...)
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags}
	c.cmd.Stderr = c.errs
	in, err := c.cmd.StdinPipe()
	require.NoError(t, err)
	out, err := c.cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, c.cmd.Start())
	t.Cleanup(func() { _ = in.Close(); _ = c.cmd.Wait() })
	c.in, c.out = in, bufio.NewReader(out)
	return c
}

func (c *child) ready() {
	c.t.Helper()
	l, err := c.out.ReadString('\n')
	require.NoError(c.t, err, "%s", c.errs)
	require.Equal(c.t, "ready\n", l)
}

func (c *child) try(t try) answer {
	c.t.Helper()
	require.NoError(c.t, json.NewEncoder(c.in).Encode(t))
	l, err := c.out.ReadBytes('\n')
	require.NoError(c.t, err, "%s", c.errs)
	var a answer
	require.NoError(c.t, json.Unmarshal(l, &a))
	return a
}

// inNamespaces reports whether t runs as the root of a user namespace of its own, with a network and
// mounts of its own. In the process that does not, it runs t in another that does.
func inNamespaces(t *testing.T) bool {
	t.Helper()
	const inside = "SLUICE_TEST_IN_NAMESPACE"
	if os.Getenv(inside) != "" {
		return true
	}
	skip := t.Skipf
	if os.Getenv(namespacesRequired) == "1" {
		skip = t.Fatalf
	}
	spawn := func(name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Env = append(os.Environ(), inside+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
		return cmd
	}
	if out, err := spawn("sh", "-c", "mount --make-rprivate / && ip link set lo up").CombinedOutput(); err != nil {
		skip("the host lets no user make a network and mounts of its own: %v: %s", err, out)
	}
	out, err := spawn(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v").CombinedOutput()
	require.NoError(t, err, "%s", out)
	t.Logf("%s", out)
	require.Contains(t, string(out), "--- PASS: "+t.Name(), "the test ran in its namespaces")
	return false
}

// writeCertificates writes to dir a root, and the certificate it signs for the two names outside.
func writeCertificates(t *testing.T, dir string) {
	t.Helper()
	write := func(name, kind string, der []byte) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600))
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	write("root.pem", "CERTIFICATE", der)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "outside"}, DNSNames: []string{modelHost, toolsHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
	require.NoError(t, err)
	write("outside.pem", "CERTIFICATE", der)
	der, err = x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	write("outside-key.pem", "PRIVATE KEY", der)
}

// outsideOf starts the network outside, with sluice's network linked to it, and returns the directory a
// box's processes read and the product whose folder is in it.
func outsideOf(t *testing.T) (string, *product) {
	t.Helper()
	// A file system of these namespaces, which a box may mount read-only.
	dir, err := os.MkdirTemp("", "slb")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, sh(`mount --make-rprivate / && mount -t tmpfs none "$DIR"`, "DIR="+dir))
	t.Cleanup(func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) })
	p := &product{t: t, dir: filepath.Join(dir, "sluice"), client: egressapi.NewClient(filepath.Join(dir, "sluice", "control.sock"))}
	for _, d := range []string{p.dir, filepath.Join(p.dir, "keys"), filepath.Join(dir, "view")} {
		require.NoError(t, os.Mkdir(d, 0o700))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hosts"), []byte(outsideAddr+" "+modelHost+" "+toolsHost+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "nsswitch.conf"), []byte("hosts: files\n"), 0o600))
	writeCertificates(t, dir)
	outside := startChild(t, "outside", syscall.CLONE_NEWNET, "DIR="+dir)
	require.NoError(t, sh(setHost, "DIR="+dir, fmt.Sprintf("OUTSIDE=%d", outside.cmd.Process.Pid)))
	_, err = io.WriteString(outside.in, "\n")
	require.NoError(t, err)
	outside.ready()
	return dir, p
}

func TestProduct_ABrainReachesItsModelThroughItsBoxAndAnotherBoxGetsNowhereItWasNotLet(t *testing.T) {
	if !inNamespaces(t) {
		return
	}
	dir, p := outsideOf(t)

	// The product: sluice, which trusts the root as it would the host's, and a table of two boxes.
	// The resolver is Go's own, as in a release, which is built without cgo.
	roots := "SSL_CERT_FILE=" + filepath.Join(dir, "root.pem")
	first, log := p.command("v1", "--replace")
	first.Env = append(first.Env, roots, "GODEBUG=netdns=go")
	p.run(first, log, "v1")
	keys, err := p.client.Keys(t.Context())
	require.NoError(t, err)
	require.Len(t, keys, 1)
	ref := egressapi.SecretRef{Caller: "body", Name: "tools"}
	s := egressapi.Secret{SecretRef: ref, Hosts: []string{toolsHost}, KeyID: keys[0].ID}
	info, err := s.Fields().Info(sealed.ValueLabel)
	require.NoError(t, err)
	s.Sealed, err = sealed.Seal(keys[0].PublicKey, info, []byte(toolsSecret))
	require.NoError(t, err)
	brain, tools := p.box("brain", modelHost), p.box("tools", toolsHost)
	tools.Bindings = []egressapi.Binding{{Placeholder: toolsPlaceholder, Secret: ref}}
	table := egressapi.Table{Workspaces: []egressapi.Workspace{brain, tools}, Secrets: []egressapi.Secret{s}}
	table.Instance = p.instance
	require.NoError(t, p.client.SetTable(t.Context(), table))

	const boxed = syscall.CLONE_NEWNS | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC
	inBrain := startChild(t, "box", boxed, "DIR="+dir, "BOX=brain")
	inTools := startChild(t, "box", boxed, "DIR="+dir, "BOX=tools")
	inBrain.ready()
	inTools.ready()
	own := filepath.Join(dir, "view", "gateway.sock")
	model := try{Do: "https", URL: "https://" + modelHost + "/v1/messages", Socket: own, Header: http.Header{"X-Api-Key": {brainKey}}}
	tool := try{Do: "http", URL: "http://" + toolsHost + "/mcp", Socket: own, Header: http.Header{"Authorization": {"Bearer " + toolsPlaceholder}}}

	works := func(when string) {
		t.Helper()
		a := inBrain.try(model)
		assert.Equal(t, http.StatusOK, a.Status, "%s: the brain reaches its model: %s", when, a.Err)
		assert.Contains(t, a.Body, brainKey, "with the key it holds itself, over TLS that ends at the model API")
		a = inTools.try(tool)
		assert.Equal(t, http.StatusOK, a.Status, "%s: the tools box reaches its server: %s", when, a.Err)
		assert.Contains(t, a.Body, "Bearer "+toolsSecret, "with the secret it never had")
	}
	works("first")

	a := inTools.try(model)
	assert.Contains(t, a.Err, "Forbidden", "the tools box reaches no model")
	a = inBrain.try(tool)
	assert.Equal(t, http.StatusForbidden, a.Status, "the brain does not reach the tool server, nor get its secret: %s", a.Body)
	for what, w := range map[string]struct {
		try  try
		want string
	}{
		"the brain's socket by its path":        {try{Do: "dial", Network: "unix", Addr: brain.Socket}, "no such file"},
		"the control socket":                    {try{Do: "dial", Network: "unix", Addr: filepath.Join(p.dir, "control.sock")}, "no such file"},
		"the model's address with no gateway":   {try{Do: "dial", Network: "tcp", Addr: outsideAddr + ":443"}, "unreachable"},
		"taking its own socket's place":         {try{Do: "remove", Path: own}, "read-only"},
		"the brain's request on its own socket": {model, "Forbidden"},
	} {
		assert.Contains(t, inTools.try(w.try).Err, w.want, "%s", what)
	}
	require.NoError(t, exec.Command("test", "-S", brain.Socket).Run(), "control: the brain's socket is at the path the tools box tried")

	// The boxes go on while sluice is started again: each has the directory, where the new socket is.
	require.NoError(t, first.Process.Kill())
	_ = first.Wait()
	assert.NotEmpty(t, inTools.try(tool).Err, "no sluice, no way out")
	second, secondLog := p.command("v1", "--replace")
	second.Env = append(second.Env, roots, "GODEBUG=netdns=go")
	p.run(second, secondLog, "v1")
	assert.NotEmpty(t, inTools.try(tool).Err, "nor with one that has no table")
	table.Instance = p.instance
	require.NoError(t, p.client.SetTable(t.Context(), table))
	works("started again")

	require.NoError(t, second.Process.Signal(syscall.SIGTERM))
	require.NoError(t, second.Wait())
	for _, l := range []*bytes.Buffer{log, secondLog} {
		require.Contains(t, l.String(), "workspace=brain", "control: the log holds what the boxes did")
		for _, secret := range []string{brainKey, toolsSecret} {
			assert.False(t, strings.Contains(l.String(), secret), "sluice logged %s", secret)
		}
	}
	require.NoError(t, errors.Join(inBrain.in.Close(), inTools.in.Close()))
}
