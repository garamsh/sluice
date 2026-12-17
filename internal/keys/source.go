package keys

import (
	"crypto/ecdh"
	"fmt"
)

// Source is where the gateway's private keys are kept: a key directory or an OS keychain's item.
type Source interface {
	// Load returns the keys held, by ID, and an error for each one refused.
	Load() (map[string]*ecdh.PrivateKey, []error)
	// Create makes a key when none is held and returns its ID, or "" when one is held already.
	Create() (string, error)
	// String names where the keys are kept, for the log; it holds no key.
	String() string
}

// Dir is a key directory as Load and Create read and write it.
type Dir string

// Load returns Load(d).
func (d Dir) Load() (map[string]*ecdh.PrivateKey, []error) { return Load(string(d)) }

// Create returns Create(d).
func (d Dir) Create() (string, error) { return Create(string(d)) }

func (d Dir) String() string { return "the key directory " + string(d) }

// The stores the gateway's --key-store flag names.
const (
	// StoreFile keeps the keys as files of a key directory, as on a host or a cluster.
	StoreFile = "file"
	// StoreKeychain keeps the gateway's one key in an OS keychain's item, as on a PC.
	StoreKeychain = "keychain"
)

// Choose returns the Source store names: dir for StoreFile, and kc for StoreKeychain when kc
// answers. When it does not, Choose returns dir all the same, so that a PC with no keychain (a
// session with no Secret Service, a service manager's process with no session bus) still has its
// key, and the reason the keychain was passed over, which the caller logs as a warning. Another
// store is an error.
func Choose(store string, dir Dir, kc Keychain) (src Source, passedOver error, err error) {
	switch store {
	case StoreFile:
		return dir, nil, nil
	case StoreKeychain:
		if err := kc.Probe(); err != nil {
			return dir, err, nil
		}
		return kc, nil, nil
	default:
		return nil, nil, fmt.Errorf("--key-store %q is neither %q nor %q", store, StoreFile, StoreKeychain)
	}
}
