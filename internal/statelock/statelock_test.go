package statelock_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/statelock"
)

// holdEnv names, to a run of this test binary, the directory it holds until it is ended.
const holdEnv = "STATELOCK_TEST_HOLD"

// aloneEnv, when set beside holdEnv, has it hold the directory alone.
const aloneEnv = "STATELOCK_TEST_ALONE"

// TestMain runs the tests, or holds a directory for one of them: a POSIX lock never keeps out the
// process that holds it, so another holder is another process.
func TestMain(m *testing.M) {
	dir := os.Getenv(holdEnv)
	if dir == "" {
		os.Exit(m.Run())
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	take := statelock.Share
	if os.Getenv(aloneEnv) != "" {
		take = func(dir string) (io.Closer, error) { return statelock.Replace(context.Background(), dir) }
	}
	l, err := take(dir)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println("held")
	<-term
	_ = l.Close()
}

// holdElsewhere has another process share dir, or hold it as env says, and returns it.
func holdElsewhere(t *testing.T, dir string, env ...string) *exec.Cmd {
	t.Helper()
	c := exec.Command(os.Args[0])
	c.Env = append(append(os.Environ(), holdEnv+"="+dir), env...)
	out, err := c.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, c.Start())
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "held\n", line)
	return c
}

func closeAtEnd(t *testing.T, c io.Closer) { t.Cleanup(func() { _ = c.Close() }) }

func TestShare_LeavesThoseThatShareTheDirectory(t *testing.T) {
	dir := t.TempDir()
	other := holdElsewhere(t, dir)
	l, err := statelock.Share(dir)
	require.NoError(t, err)
	closeAtEnd(t, l)
	assert.NoError(t, other.Process.Signal(syscall.Signal(0)), "the other goes on")
}

func TestShare_RefusesADirectoryAnotherProcessHasAloneUntilItEnds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	other := holdElsewhere(t, dir, aloneEnv+"=1")
	fi, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), fi.Mode().Perm(), "the directory it made")

	_, err = statelock.Share(dir)
	require.ErrorIs(t, err, statelock.ErrHeld)
	require.NoError(t, other.Process.Signal(syscall.Signal(0)), "the holder goes on")

	require.NoError(t, other.Process.Kill())
	_ = other.Wait()
	l, err := statelock.Share(dir)
	require.NoError(t, err, "a holder that was killed leaves no lock behind")
	closeAtEnd(t, l)
}

func TestReplace_EndsEveryProcessThatSharesTheDirectory(t *testing.T) {
	dir := t.TempDir()
	first, second := holdElsewhere(t, dir), holdElsewhere(t, dir)
	l, err := statelock.Replace(t.Context(), dir)
	require.NoError(t, err)
	closeAtEnd(t, l)
	assert.NoError(t, first.Wait(), "it ended by itself, on SIGTERM")
	assert.NoError(t, second.Wait(), "and so did the other")
}

func TestReplace_EndsTheOneThatHasTheDirectoryAlone(t *testing.T) {
	dir := t.TempDir()
	other := holdElsewhere(t, dir, aloneEnv+"=1")
	l, err := statelock.Replace(t.Context(), dir)
	require.NoError(t, err)
	closeAtEnd(t, l)
	assert.NoError(t, other.Wait(), "it ended by itself, on SIGTERM")
}

func TestReplace_TakesADirectoryNobodyHolds(t *testing.T) {
	l, err := statelock.Replace(t.Context(), t.TempDir())
	require.NoError(t, err)
	closeAtEnd(t, l)
}

func TestReplace_KillsAHolderThatDoesNotEnd(t *testing.T) {
	dir := t.TempDir()
	other := holdElsewhere(t, dir)
	require.NoError(t, other.Process.Signal(syscall.SIGSTOP), "a stopped process does not act on SIGTERM")
	l, err := statelock.Replace(t.Context(), dir)
	require.NoError(t, err)
	closeAtEnd(t, l)
	_ = other.Wait()
	assert.Equal(t, syscall.SIGKILL, other.ProcessState.Sys().(syscall.WaitStatus).Signal())
}

// A start that is given up while it waits must leave the directory to whoever takes it next.
func TestReplace_GivenUpEndsNobodyMore(t *testing.T) {
	dir := t.TempDir()
	stopped := holdElsewhere(t, dir)
	require.NoError(t, stopped.Process.Signal(syscall.SIGSTOP), "it does not end on SIGTERM")
	ctx, giveUp := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := statelock.Replace(ctx, dir)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("it did not wait: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	giveUp()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("it waits on")
	}

	require.NoError(t, stopped.Process.Kill())
	_ = stopped.Wait()
	next := holdElsewhere(t, dir, aloneEnv+"=1")
	_, err := statelock.Replace(ctx, dir)
	require.ErrorIs(t, err, context.Canceled)
	time.Sleep(200 * time.Millisecond)
	require.NoError(t, next.Process.Signal(syscall.Signal(0)))
	_, err = statelock.Share(dir)
	require.ErrorIs(t, err, statelock.ErrHeld, "the next one has the directory still")
	_, err = statelock.Replace(ctx, t.TempDir())
	require.ErrorIs(t, err, context.Canceled, "and one nobody holds is not taken either")
}
