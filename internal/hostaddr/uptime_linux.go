package hostaddr

import (
	"time"

	"golang.org/x/sys/unix"
)

// uptime is the machine's, its sleep included.
func uptime() (time.Duration, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return 0, err
	}
	return time.Duration(now.Nano()), nil
}
