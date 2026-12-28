// Package hostaddr reads the addresses of the host around the machine the gateway runs in, which that
// machine does not have itself (sluice ADR 0031).
package hostaddr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"time"
)

// Holds is how long what the file says lasts: one that says longer is refused.
const Holds = 30 * time.Second

const (
	// apart is how far the file's two clocks may be from each other.
	apart = time.Second
	// maxFile bounds the file.
	maxFile = 64 << 10
)

// File is the path of the file, whose form docs/architecture/egress.md states.
type File string

// Supported is an error on an OS whose uptime the gateway cannot read.
func Supported() error {
	_, err := uptime()
	return err
}

// Beside returns what gives own's addresses and f's, for a gateway's HostAddrs. It gives an error while
// either cannot be read, and while f's hold no more.
func (f File) Beside(own func() ([]netip.Prefix, error)) func() ([]netip.Prefix, error) {
	return func() ([]netip.Prefix, error) {
		here, err := own()
		if err != nil {
			return nil, err
		}
		around, err := f.addrs()
		if err != nil {
			return nil, fmt.Errorf("read the addresses of the host around: %w", err)
		}
		return append(here, around...), nil
	}
}

func (f File) addrs() ([]netip.Prefix, error) {
	raw, err := f.content()
	if err != nil {
		return nil, err
	}
	var said struct {
		Until    float64   `json:"until"`
		Wall     float64   `json:"wall"`
		Networks *[]string `json:"networks"`
	}
	if err := json.Unmarshal(raw, &said); err != nil {
		return nil, err
	}
	if said.Networks == nil {
		return nil, errors.New("the file has no networks")
	}
	if err := holds(said.Until, said.Wall); err != nil {
		return nil, err
	}
	addrs := make([]netip.Prefix, len(*said.Networks))
	for i, s := range *said.Networks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%v is an IPv4 address written as an IPv6 one", p)
		}
		addrs[i] = p
	}
	return addrs, nil
}

func (f File) content() ([]byte, error) {
	file, err := os.Open(string(f))
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", string(f), maxFile)
	}
	return raw, nil
}

// holds returns why a file that holds to the uptime until, when the wall clock says wall, holds no more.
func holds(until, wall float64) error {
	up, err := uptime()
	if err != nil {
		return err
	}
	left := until - up.Seconds()
	if left <= 0 || left > Holds.Seconds() {
		return fmt.Errorf("the file held to the uptime %.1f s, and it is %.1f s", until, up.Seconds())
	}
	now := float64(time.Now().UnixNano()) / float64(time.Second)
	if math.Abs(wall-now-left) > apart.Seconds() {
		return errors.New("the machine stood still, or its clock was set, since the file was written")
	}
	return nil
}
