//go:build !linux

package hostaddr

import (
	"errors"
	"time"
)

func uptime() (time.Duration, error) { return 0, errors.ErrUnsupported }
