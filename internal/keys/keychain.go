package keys

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/garamsh/sluice/sealed"
)

// Keyring is an OS keychain, as github.com/zalando/go-keyring reaches it: the Secret Service over
// the session's D-Bus on Linux, and the login keychain through /usr/bin/security on macOS. Get answers
// ErrNotFound for an item it does not hold.
type Keyring interface {
	Get(service, account string) (string, error)
	Set(service, account, secret string) error
}

// ErrNotFound is a Keyring's answer for an item it does not hold.
var ErrNotFound = errors.New("the keychain holds no such item")

// ErrNoKeychain wraps the reason a keychain cannot be used: no Secret Service on the session bus, no
// session bus, no /usr/bin/security, a platform go-keyring has no keychain for, or no answer in time.
var ErrNoKeychain = errors.New("no OS keychain")

// OSKeyring is the platform's keychain, through go-keyring, which calls no C, so sluice still builds
// for macOS without cgo.
type OSKeyring struct{}

// Get returns the secret of the item service and account name, or ErrNotFound.
func (OSKeyring) Get(service, account string) (string, error) {
	v, err := keyring.Get(service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return v, err
}

// Set makes or replaces the item service and account name with secret.
func (OSKeyring) Set(service, account, secret string) error {
	return keyring.Set(service, account, secret)
}

// KeychainService is the service of the keychain item the gateway's key is kept in.
const KeychainService = "sh.garam.sluice"

// DefaultKeychainAccount is the account of that item unless the gateway is given another.
const DefaultKeychainAccount = "gateway-key"

// DefaultKeychainTimeout bounds each call to the keychain: long enough for a person to unlock a
// locked keychain at its prompt, short enough that a keychain with no one to answer it does not
// hold the gateway's start or a table for good.
const DefaultKeychainTimeout = time.Minute

// Keychain keeps the gateway's one private key in an item of an OS keychain (mvmd ADR 0118 item 10:
// a PC's key, whose private half is in the OS keychain), as the PKCS#8 PEM a key file holds, so that
// on a PC the key is not a file that any of the user's programs reads by its path. A Keychain made by
// NewKeychainOf holds the key once it has read or made it, and Load answers that key from then on
// without asking the keychain again (ADR 0011); its copies share what it holds.
type Keychain struct {
	Ring    Keyring
	Service string
	Account string
	// Timeout bounds each call to Ring; 0 is DefaultKeychainTimeout. A call that does not answer in
	// time is left to finish on its own, and its answer is dropped.
	Timeout time.Duration
	// held is the key read or made, nil until then; a Keychain made without NewKeychainOf has no
	// place to hold it, and reads the item at each Load.
	held *atomic.Pointer[ecdh.PrivateKey]
}

// NewKeychain returns the Keychain of the OS keychain's item KeychainService and account.
func NewKeychain(account string) Keychain {
	return NewKeychainOf(OSKeyring{}, KeychainService, account)
}

// NewKeychainOf returns the Keychain of ring's item service and account, which holds the key once it
// has read or made it.
func NewKeychainOf(ring Keyring, service, account string) Keychain {
	return Keychain{Ring: ring, Service: service, Account: account, held: new(atomic.Pointer[ecdh.PrivateKey])}
}

func (k Keychain) String() string {
	return fmt.Sprintf("the keychain item %s/%s", k.Service, k.Account)
}

// Probe returns nil when the keychain answers, whether or not it holds the item, and an error
// wrapping ErrNoKeychain when it does not.
func (k Keychain) Probe() error {
	_, err := k.get()
	if err == nil || errors.Is(err, ErrNotFound) {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrNoKeychain, err)
}

// Load returns the key the item holds, by ID: none, and no error, when the keychain holds no such
// item, and an error naming the item, never quoting its content, when the keychain does not answer
// or the item is not an X25519 private key in PKCS#8 PEM. Once a Load or a Create has the key, Load
// answers it without asking the keychain, so a key put in the item later is read at the next start;
// an absent item, a keychain that does not answer and an item that is not a key are asked again at
// the next Load.
func (k Keychain) Load() (map[string]*ecdh.PrivateKey, []error) {
	keys := map[string]*ecdh.PrivateKey{}
	if k.held != nil {
		if key := k.held.Load(); key != nil {
			keys[sealed.KeyID(key.PublicKey().Bytes())] = key
			return keys, nil
		}
	}
	key, err := k.key()
	switch {
	case errors.Is(err, ErrNotFound):
		return keys, nil
	case err != nil:
		return keys, []error{err}
	}
	k.hold(key)
	keys[sealed.KeyID(key.PublicKey().Bytes())] = key
	return keys, nil
}

// hold keeps key as the one Load answers, on a Keychain that has a place for it.
func (k Keychain) hold(key *ecdh.PrivateKey) {
	if k.held != nil {
		k.held.Store(key)
	}
}

// key reads and parses the item.
func (k Keychain) key() (*ecdh.PrivateKey, error) {
	v, err := k.get()
	if errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", k, ErrNoKeychain, err)
	}
	b := []byte(v)
	defer clear(b)
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s: is above %d bytes", k, maxFile)
	}
	key, err := sealed.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k, err)
	}
	return key, nil
}

// Create makes an X25519 private key in the item when the keychain holds no such item, and returns
// its ID, or "" when the item holds a key already. It refuses to replace an item that is not a key,
// and reads the item back after writing it, so a write the keychain dropped is an error rather than
// a key the gateway does not hold.
func (k Keychain) Create() (string, error) {
	switch _, err := k.key(); {
	case err == nil:
		return "", nil
	case !errors.Is(err, ErrNotFound):
		return "", fmt.Errorf("%w, so no key is made over it", err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	defer clear(der)
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(b)
	if err := k.set(string(b)); err != nil {
		return "", fmt.Errorf("write %s: %w", k, err)
	}
	made := sealed.KeyID(key.PublicKey().Bytes())
	held, err := k.key()
	if err != nil {
		return "", fmt.Errorf("read back the key written: %w", err)
	}
	if got := sealed.KeyID(held.PublicKey().Bytes()); got != made {
		return "", fmt.Errorf("%s holds the key %s after the key %s was written to it", k, got, made)
	}
	k.hold(held)
	return made, nil
}

// get reads the item within the timeout.
func (k Keychain) get() (string, error) {
	return within(k.timeout(), func() (string, error) { return k.Ring.Get(k.Service, k.Account) })
}

// set writes the item within the timeout.
func (k Keychain) set(secret string) error {
	_, err := within(k.timeout(), func() (struct{}, error) { return struct{}{}, k.Ring.Set(k.Service, k.Account, secret) })
	return err
}

func (k Keychain) timeout() time.Duration {
	if k.Timeout <= 0 {
		return DefaultKeychainTimeout
	}
	return k.Timeout
}

// within returns what f returns, or an error once timeout passes first. f's answer then goes to a
// channel no one reads, which is buffered, so f's goroutine still ends when f does.
func within[T any](timeout time.Duration, f func() (T, error)) (T, error) {
	type answer struct {
		v   T
		err error
	}
	done := make(chan answer, 1)
	go func() {
		v, err := f()
		done <- answer{v, err}
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case a := <-done:
		return a.v, a.err
	case <-t.C:
		var zero T
		return zero, fmt.Errorf("the keychain did not answer within %v", timeout)
	}
}
