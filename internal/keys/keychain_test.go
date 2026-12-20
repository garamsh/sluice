package keys_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/keys"
)

// fakeKeyring is a keychain in memory, or one that is not there when down is set, or one that
// keeps a write to itself when drop is set.
type fakeKeyring struct {
	mu    sync.Mutex
	items map[[2]string]string
	down  error
	drop  bool
	gets  int
	sets  int
}

func newFakeKeyring() *fakeKeyring { return &fakeKeyring{items: map[[2]string]string{}} }

func (f *fakeKeyring) Get(service, account string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	if f.down != nil {
		return "", f.down
	}
	v, ok := f.items[[2]string{service, account}]
	if !ok {
		return "", keys.ErrNotFound
	}
	return v, nil
}

func (f *fakeKeyring) Set(service, account, secret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets++
	if f.down != nil {
		return f.down
	}
	if !f.drop {
		f.items[[2]string{service, account}] = secret
	}
	return nil
}

// stuckKeyring never answers until release is closed, as a keychain waiting at an unlock prompt.
type stuckKeyring struct{ release chan struct{} }

func (s stuckKeyring) Get(string, string) (string, error) { <-s.release; return "", keys.ErrNotFound }
func (s stuckKeyring) Set(string, string, string) error   { <-s.release; return nil }

func keychain(ring keys.Keyring) keys.Keychain {
	return keys.NewKeychainOf(ring, keys.KeychainService, "test")
}

func TestKeychain_CreateMakesAKeyLoadReadsAndKeepsIt(t *testing.T) {
	ring := newFakeKeyring()
	kc := keychain(ring)

	held, errs := kc.Load()
	assert.Empty(t, errs, "an item the keychain does not hold is no key, not an error")
	assert.Empty(t, held)

	made, err := kc.Create()
	require.NoError(t, err)
	require.NotEmpty(t, made)
	stored := ring.items[[2]string{keys.KeychainService, "test"}]
	assert.Contains(t, stored, "-----BEGIN PRIVATE KEY-----", "the item holds the PKCS #8 PEM a key file holds")

	held, errs = kc.Load()
	assert.Empty(t, errs)
	assert.Equal(t, []string{made}, keys.IDs(held), "the key made is the one Load reads, by its ID")

	again, err := kc.Create()
	require.NoError(t, err)
	assert.Empty(t, again, "Create makes no key over the one held")
	assert.Equal(t, stored, ring.items[[2]string{keys.KeychainService, "test"}], "and leaves the item as it was")
	assert.Equal(t, 1, ring.sets)
}

func TestKeychain_TakesAKeyPutThereAsAKeyFileHoldsIt(t *testing.T) {
	ring := newFakeKeyring()
	k, p := newKey(t)
	ring.items[[2]string{keys.KeychainService, "test"}] = string(p)

	held, errs := keychain(ring).Load()
	assert.Empty(t, errs)
	assert.Equal(t, []string{id(k)}, keys.IDs(held))
}

func TestKeychain_RefusesAnItemThatIsNotAKeyAndMakesNoneOverIt(t *testing.T) {
	ring := newFakeKeyring()
	ring.items[[2]string{keys.KeychainService, "test"}] = "not a key, and secret"
	kc := keychain(ring)

	held, errs := kc.Load()
	assert.Empty(t, held)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "sh.garam.sluice/test", "the error names the item")
	assert.NotContains(t, errs[0].Error(), "secret", "and never quotes its content")

	_, err := kc.Create()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no key is made over it")
	assert.Equal(t, 0, ring.sets)
	assert.Equal(t, "not a key, and secret", ring.items[[2]string{keys.KeychainService, "test"}])
}

func TestKeychain_CreateRefusesAWriteTheKeychainDidNotKeep(t *testing.T) {
	ring := newFakeKeyring()
	ring.drop = true

	_, err := keychain(ring).Create()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read back the key written")
}

func TestKeychain_NoKeychain(t *testing.T) {
	ring := newFakeKeyring()
	ring.down = errors.New("the name org.freedesktop.secrets was not provided by any .service files")
	kc := keychain(ring)

	err := kc.Probe()
	require.ErrorIs(t, err, keys.ErrNoKeychain)
	assert.Contains(t, err.Error(), "org.freedesktop.secrets")

	held, errs := kc.Load()
	assert.Empty(t, held)
	require.Len(t, errs, 1)
	assert.ErrorIs(t, errs[0], keys.ErrNoKeychain)

	_, err = kc.Create()
	assert.ErrorIs(t, err, keys.ErrNoKeychain)
}

func TestKeychain_ACallThatDoesNotAnswerInTimeIsNoKeychain(t *testing.T) {
	ring := stuckKeyring{release: make(chan struct{})}
	t.Cleanup(func() { close(ring.release) })
	kc := keychain(ring)
	kc.Timeout = 20 * time.Millisecond

	err := kc.Probe()
	require.ErrorIs(t, err, keys.ErrNoKeychain)
	assert.Contains(t, err.Error(), "did not answer within 20ms")

	_, errs := kc.Load()
	require.Len(t, errs, 1)
	assert.ErrorIs(t, errs[0], keys.ErrNoKeychain)
}

// Once the key is read, Load answers it without asking the keychain again; what is not a key is asked
// again at the next Load.
func TestKeychain_LoadHoldsTheKeyOnceRead(t *testing.T) {
	ring := newFakeKeyring()
	kc := keychain(ring)
	held, errs := kc.Load()
	require.Empty(t, errs)
	require.Empty(t, held)
	require.Equal(t, 1, ring.gets, "an absent item is no key")
	held, _ = kc.Load()
	require.Empty(t, held)
	require.Equal(t, 2, ring.gets, "and is asked again")

	made, err := kc.Create()
	require.NoError(t, err)
	gets := ring.gets
	for range 3 {
		held, errs = kc.Load()
		require.Empty(t, errs)
		require.Contains(t, held, made)
	}
	assert.Equal(t, gets, ring.gets, "the key made is held, and the keychain is not asked for it again")

	other := keychain(ring)
	held, errs = other.Load()
	require.Empty(t, errs)
	require.Contains(t, held, made)
	gets = ring.gets
	ring.down = errors.New("the keychain was locked")
	held, errs = other.Load()
	require.Empty(t, errs, "a key read once is answered while the keychain does not answer")
	require.Contains(t, held, made)
	assert.Equal(t, gets, ring.gets)
}

func TestChoose(t *testing.T) {
	dir := keys.Dir(t.TempDir())

	src, passedOver, err := keys.Choose(keys.StoreFile, dir, keychain(newFakeKeyring()))
	require.NoError(t, err)
	assert.NoError(t, passedOver)
	assert.Equal(t, dir, src, "file keeps the keys in the directory")

	kc := keychain(newFakeKeyring())
	src, passedOver, err = keys.Choose(keys.StoreKeychain, dir, kc)
	require.NoError(t, err)
	assert.NoError(t, passedOver)
	assert.Equal(t, kc, src, "keychain keeps the key in the keychain's item when the keychain answers")

	down := newFakeKeyring()
	down.down = errors.New("no session bus")
	src, passedOver, err = keys.Choose(keys.StoreKeychain, dir, keychain(down))
	require.NoError(t, err)
	assert.ErrorIs(t, passedOver, keys.ErrNoKeychain, "the reason the keychain was passed over is the caller's to warn of")
	assert.Equal(t, dir, src, "and with no keychain the keys stay in the directory")

	_, _, err = keys.Choose("vault", dir, kc)
	assert.ErrorContains(t, err, `"vault"`)
}

func TestDir_IsLoadAndCreateOfItsDirectory(t *testing.T) {
	dir := keys.Dir(t.TempDir())
	made, err := dir.Create()
	require.NoError(t, err)
	held, errs := dir.Load()
	assert.Empty(t, errs)
	assert.Equal(t, []string{made}, keys.IDs(held))
	assert.Equal(t, "the key directory "+string(dir), dir.String())
}
