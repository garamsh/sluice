package statelock_test

import (
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namespacesRequired, set to 1, makes a test fail where the host lets no user make namespaces, as CI
// sets it so that its pass says the test ran.
const namespacesRequired = "SLUICE_TEST_REDIRECT_REQUIRED"

// A process in another PID namespace has no number here to send a signal to.
func TestReplace_LeavesAHolderInAnotherPIDNamespace(t *testing.T) {
	in := func(c *exec.Cmd) *exec.Cmd {
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID, Setpgid: true,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
		return c
	}
	if out, err := in(exec.Command("true")).CombinedOutput(); err != nil {
		if os.Getenv(namespacesRequired) == "1" {
			t.Fatalf("the host lets no user make a PID namespace: %v: %s", err, out)
		}
		t.Skipf("the host lets no user make a PID namespace: %v: %s", err, out)
	}
	dir := t.TempDir()
	holder := holdElsewhere(t, dir)
	c := in(exec.Command(os.Args[0]))
	c.Env = append(os.Environ(), holdEnv+"="+dir, aloneEnv+"=1")
	out, err := c.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, 1, exit.ExitCode())
	assert.Contains(t, string(out), "another PID namespace")
	assert.NoError(t, holder.Process.Signal(syscall.Signal(0)), "the holder goes on")
}
