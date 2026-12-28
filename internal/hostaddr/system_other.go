//go:build !linux

package hostaddr

import (
	"errors"
	"io/fs"
	"time"
)

func uptime() (time.Duration, error) { return 0, errors.ErrUnsupported }

func owner(fs.FileInfo) (int, bool) { return 0, false }
