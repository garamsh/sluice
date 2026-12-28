package hostaddr_test

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/hostaddr"
)

var here = []netip.Prefix{netip.MustParsePrefix("10.0.2.15/24")}

func own() ([]netip.Prefix, error) { return append([]netip.Prefix(nil), here...), nil }

// said is a file's content that holds for left, whose wall clock is off by so much.
func said(t *testing.T, networks string, left, off time.Duration) string {
	raw, err := os.ReadFile("/proc/uptime")
	require.NoError(t, err)
	var up float64
	_, err = fmt.Sscan(string(raw), &up)
	require.NoError(t, err)
	wall := (time.Duration(time.Now().UnixNano()) + left + off).Seconds()
	return fmt.Sprintf(`{"until":%f,"wall":%f,"networks":%s,"later":1}`, up+left.Seconds(), wall, networks)
}

func written(t *testing.T, content string) hostaddr.File {
	path := filepath.Join(t.TempDir(), "addresses")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return hostaddr.File(path)
}

func TestBeside_GivesTheMachinesAddressesAndTheHostsAround(t *testing.T) {
	addrs, err := written(t, said(t, `["93.184.216.34/24","2606:2800:220:1::5/64"]`, 20*time.Second, 0)).Beside(own)()
	require.NoError(t, err)
	assert.Equal(t, append(here, netip.MustParsePrefix("93.184.216.34/24"), netip.MustParsePrefix("2606:2800:220:1::5/64")), addrs)

	addrs, err = written(t, said(t, `[]`, 20*time.Second, 0)).Beside(own)()
	require.NoError(t, err)
	assert.Equal(t, here, addrs, "a host with no address")
}

func TestBeside_IsAnErrorWhereTheFileDoesNotHold(t *testing.T) {
	for name, content := range map[string]string{
		"it ran out":                 said(t, `[]`, -time.Second, 0),
		"it holds too long":          said(t, `[]`, hostaddr.Holds+time.Minute, 0),
		"the clock went on":          said(t, `[]`, 20*time.Second, -3*time.Second),
		"the clock went back":        said(t, `[]`, 20*time.Second, 3*time.Second),
		"it has no networks":         said(t, `null`, 20*time.Second, 0),
		"an address has no length":   said(t, `["93.184.216.34"]`, 20*time.Second, 0),
		"an address is empty":        said(t, `["93.184.216.34/24",""]`, 20*time.Second, 0),
		"an address is null":         said(t, `[null]`, 20*time.Second, 0),
		"an address has a zone":      said(t, `["fe80::1%en0/64"]`, 20*time.Second, 0),
		"an address is IPv4 in IPv6": said(t, `["::ffff:93.184.216.34/120"]`, 20*time.Second, 0),
		"it is too large":            said(t, `[]`, 20*time.Second, 0) + strings.Repeat(" ", 64<<10),
		"it is cut":                  `{"until":`,
		"it is empty":                ``,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := written(t, content).Beside(own)()
			require.Error(t, err)
		})
	}
	_, err := hostaddr.File(filepath.Join(t.TempDir(), "none")).Beside(own)()
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestBeside_IsAnErrorWhereTheMachinesAddressesCannotBeRead(t *testing.T) {
	broken := errors.New("no interfaces")
	_, err := written(t, said(t, `[]`, 20*time.Second, 0)).Beside(func() ([]netip.Prefix, error) { return nil, broken })()
	require.ErrorIs(t, err, broken)
}

// Whoever may write the file or put another in its place says what is refused.
func TestBeside_IsAnErrorWhereOthersMayWriteTheFile(t *testing.T) {
	f := written(t, said(t, `[]`, 20*time.Second, 0))
	folder := filepath.Dir(string(f))
	for _, tt := range []struct {
		file, folder os.FileMode
		read         bool
	}{
		{0o600, 0o700, true}, {0o644, 0o755, true},
		{0o620, 0o700, false}, {0o602, 0o700, false}, {0o600, 0o720, false}, {0o600, 0o702, false}, {0o600, 0o1777, false},
	} {
		require.NoError(t, os.Chmod(string(f), tt.file))
		require.NoError(t, syscall.Chmod(folder, uint32(tt.folder)))
		_, err := f.Beside(own)()
		assert.Equal(t, tt.read, err == nil, "file %o, folder %o: %v", tt.file, tt.folder, err)
	}
}
