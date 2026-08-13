package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"

	"github.com/visterion/atlassian-cli/internal/ownerfile"
)

// Argon2id parameters per RFC 9106 §4's second recommended option (used when
// much less than 2 GiB of memory is available, which is the safe assumption
// for a CLI that might run inside a small CI container).
const (
	argon2Time    = 3
	argon2Memory  = 64 * 1024 // KiB
	argon2Threads = 4
	argon2KeyLen  = 32 // AES-256

	saltSize = 16
)

// DecryptError reports that a file store could not be authenticated, most
// likely because of a wrong passphrase: AES-GCM's tag check failed, which
// for a well-formed file only happens when the derived key is wrong. It is
// a distinct type so the CLI can print guidance ("check
// ATL_STORE_PASSPHRASE") instead of a raw crypto error. It is deliberately
// never returned for a structurally broken file (too short, or valid
// decryption producing non-JSON) — see CorruptFileError for that.
type DecryptError struct {
	Path string
	Err  error
}

func (e *DecryptError) Error() string {
	return fmt.Sprintf("could not decrypt %s: %v (wrong passphrase?)", e.Path, e.Err)
}
func (e *DecryptError) Unwrap() error { return e.Err }

// CorruptFileError reports that a credential file is structurally broken —
// truncated below the salt or nonce it must contain, or (in principle,
// since AES-GCM authenticates the ciphertext) a successful decrypt that
// didn't yield valid JSON. Kept distinct from DecryptError so a truncated
// or damaged file doesn't send the user hunting for a passphrase problem
// that isn't the cause.
type CorruptFileError struct {
	Path string
	Err  error
}

func (e *CorruptFileError) Error() string {
	return fmt.Sprintf("credential file %s is corrupt: %v", e.Path, e.Err)
}
func (e *CorruptFileError) Unwrap() error { return e.Err }

type fileStore struct {
	mu         sync.Mutex
	path       string
	passphrase []byte
	salt       []byte
	key        []byte
	data       map[string]string
}

// openFile opens (creating if absent) a passphrase-protected credential
// file. There is no mode where this store exists without a passphrase:
// "encrypted" without a key is obfuscation, not encryption (spec §4.4).
func openFile(path string, passphrase []byte) (Store, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("file store requires a non-empty passphrase")
	}

	f := &fileStore{
		path:       path,
		passphrase: append([]byte(nil), passphrase...),
		data:       map[string]string{},
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// Read-locked so that opening never races a concurrent process's
	// first-ever write: reloadLocked picks up whatever salt actually made it
	// to disk. This is a read (nothing is persisted here), so it uses the
	// shared lock and doesn't serialise against other readers.
	if err := withFileRLock(f.path, f.reloadLocked); err != nil {
		return nil, err
	}
	return f, nil
}

func deriveKey(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

func (f *fileStore) Get(k string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := withFileRLock(f.path, f.reloadLocked); err != nil {
		return "", err
	}
	v, ok := f.data[k]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (f *fileStore) Set(k, v string) error {
	if len(v) > MaxBlobBytes {
		return ErrTooBig
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return withFileLock(f.path, func() error {
		if err := f.reloadLocked(); err != nil {
			return err
		}
		f.data[k] = v
		return f.persistLocked()
	})
}

func (f *fileStore) Delete(k string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return withFileLock(f.path, func() error {
		if err := f.reloadLocked(); err != nil {
			return err
		}
		delete(f.data, k)
		return f.persistLocked()
	})
}

func (f *fileStore) List(prefix string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := withFileRLock(f.path, f.reloadLocked); err != nil {
		return nil, err
	}
	var out []string
	for k := range f.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// reloadLocked re-reads and decrypts the file from disk into f.data, called
// with f.mu and the cross-process file lock both held. If the file doesn't
// exist yet, it leaves the in-memory state (empty on first open) alone.
// Re-deriving the key from whatever salt is actually on disk — rather than
// trusting f.salt from a previous read — is what lets two stores opened
// against the same not-yet-existing path converge on one salt instead of
// permanently disagreeing about the key.
func (f *fileStore) reloadLocked() error {
	raw, err := os.ReadFile(f.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", f.path, err)
	}

	if len(raw) < saltSize {
		return &CorruptFileError{Path: f.path, Err: errors.New("file too short to contain a salt")}
	}
	salt := append([]byte(nil), raw[:saltSize]...)
	rest := raw[saltSize:]
	key := deriveKey(f.passphrase, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(rest) < gcm.NonceSize() {
		return &CorruptFileError{Path: f.path, Err: errors.New("file too short to contain a nonce")}
	}
	nonce := rest[:gcm.NonceSize()]
	ciphertext := rest[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return &DecryptError{Path: f.path, Err: err}
	}

	var data map[string]string
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return &CorruptFileError{Path: f.path, Err: err}
	}

	f.salt = salt
	f.key = key
	f.data = data
	return nil
}

// persistLocked encrypts the whole in-memory map and atomically rewrites the
// file. Called with f.mu and the cross-process file lock both held, after
// reloadLocked.
func (f *fileStore) persistLocked() error {
	if len(f.salt) == 0 {
		// First-ever persist for this path: reloadLocked found nothing on
		// disk, so this store is the one that gets to pick the salt.
		salt := make([]byte, saltSize)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		f.salt = salt
		f.key = deriveKey(f.passphrase, salt)
	}

	plaintext, err := json.Marshal(f.data)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(f.key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// File layout: salt(16) || nonce(12) || ciphertext. The salt must be
	// persisted alongside the ciphertext (derivation is one-way) so a later
	// openFile can re-derive the same AES key from the passphrase.
	out := make([]byte, 0, saltSize+len(nonce)+len(ciphertext))
	out = append(out, f.salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)

	return atomicWriteOwnerOnly(f.path, out)
}

// atomicWriteOwnerOnly writes data to path via a temp file + rename so a
// reader never observes a partial write, fsyncs the temp file so the
// content survives a power loss, applies owner-only permissions, and makes
// a best-effort attempt to fsync the containing directory (a no-op on
// platforms where that isn't possible; see syncdir_other.go). Shared by the
// encrypted file store and the plaintext "insecure" store.
func atomicWriteOwnerOnly(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".creds-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Don't rely on os.CreateTemp's own default mode (0600 on Unix) to make
	// this file owner-only: that default is stdlib-internal behaviour, not
	// something this package controls or a test can pin. Widen to 0644 first
	// and then narrow back to 0600 so the permission is genuinely set by
	// this code — a test asserting 0600 must fail if the narrowing Chmod
	// below is ever deleted. (A prior "cleanup" collapsed this to a single
	// Chmod(0o600), reasoning that CreateTemp never produces anything wider
	// anyway; that made the permission assertion pass even with the chmod
	// call removed entirely, since it was then only pinning CreateTemp's
	// default. Do not repeat that "simplification".)
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close() // #nosec G104 -- Chmod's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close() // #nosec G104 -- Chmod's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close() // #nosec G104 -- Write's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close() // #nosec G104 -- Sync's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// Windows has no 0600: the Chmod above is a no-op there as far as
	// access control goes (Go maps it onto the read-only attribute), so the
	// owner-only DACL is what actually restricts this file. See
	// internal/ownerfile.
	if err := ownerfile.LockDown(path); err != nil {
		return err
	}
	return syncDir(dir)
}
