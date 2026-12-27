// Package statelock keeps a state directory one process's: the gateway that holds it is the only one
// that keeps CAs there and serves the control socket beside it (sluice ADR 0027).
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

// fileName is the file in the state directory the lock is on. Its name starts with a dot, so the key
// directory's reader, which passes such files over, never opens it: closing a second descriptor of
// it would let go of a POSIX lock.
const fileName = ".lock"

const (
	// endGrace is how long a holder that is replaced has to end after SIGTERM, before SIGKILL.
	endGrace = 10 * time.Second
	// killGrace is how long the lock may stay held after SIGKILL.
	killGrace = 5 * time.Second
	// retry is how long Replace waits between two attempts at the lock.
	retry = 20 * time.Millisecond
)

// ErrHeld is a state directory another process holds.
var ErrHeld = errors.New("another sluice holds the state directory")

// Hold takes the lock of the state directory dir, which it makes, mode 0700, when it does not exist,
// or returns ErrHeld when another process holds it. The kernel lets go of the lock when the process
// ends, however it ends. The caller keeps the Closer until then.
func Hold(dir string) (io.Closer, error) {
	f, err := open(dir)
	if err != nil {
		return nil, err
	}
	if err := lock(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Replace is Hold, but a process that holds the lock is ended first: by SIGTERM, and by SIGKILL when
// it still holds the lock 10 seconds later.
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

// lock takes the lock on f, or returns ErrHeld. The lock is POSIX's, whose holder the kernel names.
func lock(f *os.File) error {
	err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart})
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAGAIN) {
		return ErrHeld
	}
	return err
}

// holder returns the process that holds the lock on f, and false when none does.
func holder(f *os.File) (int, bool, error) {
	l := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	if err := unix.FcntlFlock(f.Fd(), unix.F_GETLK, &l); err != nil {
		return 0, false, err
	}
	return int(l.Pid), l.Type != unix.F_UNLCK, nil
}

func take(f *os.File) error {
	asked := 0
	start := time.Now()
	for {
		err := lock(f)
		if !errors.Is(err, ErrHeld) {
			return err
		}
		pid, held, err := holder(f)
		switch {
		case err != nil:
			return err
		case !held:
			continue
		case pid <= 0:
			return fmt.Errorf("%w, and it is in another PID namespace", ErrHeld)
		case pid != asked:
			asked, start = pid, time.Now()
			err = syscall.Kill(pid, syscall.SIGTERM)
		case time.Since(start) > endGrace+killGrace:
			return fmt.Errorf("%w: process %d did not end", ErrHeld, pid)
		case time.Since(start) > endGrace:
			err = syscall.Kill(pid, syscall.SIGKILL)
		}
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("end process %d, which holds the state directory: %w", pid, err)
		}
		time.Sleep(retry)
	}
}
