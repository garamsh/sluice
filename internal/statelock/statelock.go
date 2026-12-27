// Package statelock says which gateways use a state directory, by a lock the kernel lets go of when a
// process ends, however it ends: any number share it, or one that replaced them has it alone (sluice
// ADR 0027).
package statelock

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// fileName is the file in the state directory the lock is on. Its name is sluice's own, since Replace
// ends the processes that hold it, and starts with a dot, so the key directory's reader, which passes
// such files over, never opens it: closing a second descriptor of it would let go of a POSIX lock.
const fileName = ".sluice.lock"

const (
	// endGrace is how long a holder that is replaced has to end after SIGTERM, before SIGKILL.
	endGrace = 10 * time.Second
	// killGrace is how long the lock may stay held after SIGKILL.
	killGrace = 5 * time.Second
	// retry is how long Replace waits between two attempts at the lock.
	retry = 20 * time.Millisecond
)

// ErrHeld is a state directory another process has alone.
var ErrHeld = errors.New("another sluice has the state directory alone")

// Share takes a share of the state directory dir, which it makes, mode 0700, when it does not exist,
// or returns ErrHeld when a process has it alone. The caller keeps the Closer until the process ends.
func Share(dir string) (io.Closer, error) {
	f, err := open(dir)
	if err != nil {
		return nil, err
	}
	if err := lock(f, unix.F_RDLCK); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Replace takes the state directory dir, which it makes as Share does, for this process alone. Each
// process that shares it or has it alone is ended first: by SIGTERM, and by SIGKILL when it is still
// there 10 seconds later.
func Replace(dir string) (io.Closer, error) {
	f, err := open(dir)
	if err != nil {
		return nil, err
	}
	if err := take(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func open(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(dir, fileName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
}

// lock takes the lock on f, shared (F_RDLCK) or alone (F_WRLCK), or returns ErrHeld. The lock is
// POSIX's, whose holders the kernel names.
func lock(f *os.File, kind int16) error {
	err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &unix.Flock_t{Type: kind, Whence: io.SeekStart})
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAGAIN) {
		return ErrHeld
	}
	return err
}

// holder returns a process that holds the lock on f, shared or alone, and false when none does.
func holder(f *os.File) (int, bool, error) {
	l := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	if err := unix.FcntlFlock(f.Fd(), unix.F_GETLK, &l); err != nil {
		return 0, false, err
	}
	return int(l.Pid), l.Type != unix.F_UNLCK, nil
}

func take(f *os.File) error {
	asked := map[int]time.Time{}
	for {
		err := lock(f, unix.F_WRLCK)
		if !errors.Is(err, ErrHeld) {
			return err
		}
		pid, held, err := holder(f)
		since, before := asked[pid]
		switch {
		case err != nil:
			return err
		case !held:
			continue
		case pid <= 0:
			return errors.New("a sluice in another PID namespace uses the state directory")
		case !before:
			asked[pid] = time.Now()
			err = syscall.Kill(pid, syscall.SIGTERM)
		case time.Since(since) > endGrace+killGrace:
			return fmt.Errorf("process %d, which uses the state directory, did not end", pid)
		case time.Since(since) > endGrace:
			err = syscall.Kill(pid, syscall.SIGKILL)
		}
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("end process %d, which uses the state directory: %w", pid, err)
		}
		time.Sleep(retry)
	}
}
