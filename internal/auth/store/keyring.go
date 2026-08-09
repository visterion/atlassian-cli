package store

import (
	"errors"
	"sort"
	"strings"

	"github.com/99designs/keyring"
)

// serviceName is the keyring service under which every atl credential is
// stored. Combined with the "atl:" prefix in Key, this lets atl auth status
// and atl context delete --orphans enumerate exactly the entries atl owns.
const serviceName = "atl"

// realOSBackends is the allowlist passed to keyring.Open. It deliberately
// excludes keyring.FileBackend, keyring.PassBackend and keyring.KeyCtlBackend:
// atl provides its own passphrase-protected file store (store.go's "file"
// mode) and its own explicit "insecure" mode, both chosen deliberately by
// the operator. Leaving AllowedBackends nil makes keyring.Open fall through
// to *every* registered backend including the library's own unencrypted
// "file" backend, whose opener never fails — so keyring.Open could never
// return ErrNoAvailImpl, ErrUnavailable would be dead code, and a machine
// with `pass` installed would silently start writing tokens to
// ~/.password-store instead of aborting. That is exactly the gh fallback
// behaviour this task exists to avoid (spec §4.4).
var realOSBackends = []keyring.BackendType{
	keyring.WinCredBackend,
	keyring.KeychainBackend,
	keyring.SecretServiceBackend,
	keyring.KWalletBackend,
}

// keyringOpen is a package variable so tests can inject a fake backend
// without needing a real OS keyring (or the absence of one) to exercise the
// no-fallback guarantee.
var keyringOpen = keyring.Open

type keyringStore struct {
	kr keyring.Keyring
}

func openKeyring() (Store, error) {
	kr, err := keyringOpen(keyring.Config{
		ServiceName:     serviceName,
		AllowedBackends: realOSBackends,
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	// A backend can open successfully but still be unusable — e.g. a stale
	// D-Bus session for secret-service. Probe with Keys() (the same
	// enumeration call List relies on) so that failure surfaces here, as
	// ErrUnavailable with the two named ways out, instead of as a raw
	// backend-specific error on the first real Get/Set/Delete.
	if _, err := kr.Keys(); err != nil {
		return nil, ErrUnavailable
	}
	return &keyringStore{kr: kr}, nil
}

func (k *keyringStore) Get(key string) (string, error) {
	item, err := k.kr.Get(key)
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return "", ErrNotFound
		}
		return "", err
	}
	return string(item.Data), nil
}

func (k *keyringStore) Set(key, value string) error {
	if len(value) > MaxBlobBytes {
		return ErrTooBig
	}
	err := k.kr.Set(keyring.Item{
		Key:  key,
		Data: []byte(value),
	})
	if err != nil {
		if isBackendSizeError(err) {
			return ErrTooBig
		}
		return err
	}
	return nil
}

func (k *keyringStore) Delete(key string) error {
	err := k.kr.Remove(key)
	if err != nil && errors.Is(err, keyring.ErrKeyNotFound) {
		return ErrNotFound
	}
	return err
}

func (k *keyringStore) List(prefix string) ([]string, error) {
	all, err := k.kr.Keys()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, key := range all {
		if strings.HasPrefix(key, prefix) {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out, nil
}

// isBackendSizeError is a best-effort heuristic: some backends (notably
// Windows Credential Manager via wincred, whose real cap also counts the
// target/key name, not just the blob) reject an oversized write with their
// own error rather than a typed sentinel we can errors.Is against. Our own
// MaxBlobBytes check above already catches the common case; this catches
// the remainder where the key name pushes an under-the-limit value over the
// backend's actual cap.
func isBackendSizeError(err error) bool {
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"too big", "too large", "too long", "exceed", "insufficient buffer"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
