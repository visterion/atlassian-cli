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

// DecryptError reports that a file store could not be decrypted, most likely
// because of a wrong passphrase. It is a distinct type so the CLI can print
// guidance ("check ATL_STORE_PASSPHRASE") instead of a raw crypto error.
type DecryptError struct {
	Path string
	Err  error
}

func (e *DecryptError) Error() string {
	return fmt.Sprintf("could not decrypt %s: %v (wrong passphrase?)", e.Path, e.Err)
}
func (e *DecryptError) Unwrap() error { return e.Err }

type fileStore struct {
	mu   sync.Mutex
	path string
	salt []byte
	key  []byte
	data map[string]string
}

// openFile opens (creating if absent) a passphrase-protected credential
// file. There is no mode where this store exists without a passphrase:
// "encrypted" without a key is obfuscation, not encryption (spec §4.4).
func openFile(path string, passphrase []byte) (Store, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("file store requires a non-empty passphrase")
	}

	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		salt := make([]byte, saltSize)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		key := deriveKey(passphrase, salt)
		return &fileStore{path: path, salt: salt, key: key, data: map[string]string{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	if len(raw) < saltSize {
		return nil, &DecryptError{Path: path, Err: errors.New("file too short to contain a salt")}
	}
	salt := append([]byte(nil), raw[:saltSize]...)
	rest := raw[saltSize:]
	key := deriveKey(passphrase, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(rest) < gcm.NonceSize() {
		return nil, &DecryptError{Path: path, Err: errors.New("file too short to contain a nonce")}
	}
	nonce := rest[:gcm.NonceSize()]
	ciphertext := rest[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, &DecryptError{Path: path, Err: err}
	}

	var data map[string]string
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return nil, &DecryptError{Path: path, Err: err}
	}

	return &fileStore{path: path, salt: salt, key: key, data: data}, nil
}

func deriveKey(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

func (f *fileStore) Get(k string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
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
	f.data[k] = v
	return f.persistLocked()
}

func (f *fileStore) Delete(k string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.data, k)
	return f.persistLocked()
}

func (f *fileStore) List(prefix string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// persistLocked encrypts the whole in-memory map and atomically rewrites the
// file. Called with f.mu held.
func (f *fileStore) persistLocked() error {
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
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if err := lockDownFile(path); err != nil {
		return err
	}
	return syncDir(dir)
}
