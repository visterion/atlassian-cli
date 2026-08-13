package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/flock"

	"github.com/visterion/atlassian-cli/internal/ownerfile/ownerfiletest"
)

// N-1: opening a store whose containing directory doesn't exist yet must
// still work — the documented "create if absent" behaviour, which the
// locking layer must not break by trying to create a lock file inside a
// directory nothing has created yet.
func TestFileStoreOpenCreatesMissingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does", "not", "exist", "yet")
	p := filepath.Join(dir, "creds")
	s, err := openFile(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatalf("openFile into a missing directory: %v", err)
	}
	if err := s.Set("atl:acme:jira:refresh", "tok"); err != nil {
		t.Fatal(err)
	}
	v, err := s.Get("atl:acme:jira:refresh")
	if err != nil || v != "tok" {
		t.Fatalf("Get = %q, %v", v, err)
	}
}

func TestFileStoreRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openFile(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("atl:acme:jira:refresh", "tok"); err != nil {
		t.Fatal(err)
	}
	reopened, err := openFile(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := reopened.Get("atl:acme:jira:refresh")
	if err != nil || v != "tok" {
		t.Fatalf("Get = %q, %v", v, err)
	}
}

func TestFileStoreWrongPassphraseIsClearError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, _ := openFile(p, []byte("right passphrase here"))
	s.Set("atl:acme:jira:refresh", "tok")

	_, err := openFile(p, []byte("wrong passphrase here"))
	if err == nil {
		t.Fatal("expected an error for a wrong passphrase")
	}
	var target *DecryptError
	if !errors.As(err, &target) {
		t.Fatalf("want a typed DecryptError so the CLI can print guidance, got %T: %v", err, err)
	}
}

// I-1: a structurally broken file (too short to even contain a salt) must
// not be reported as a wrong-passphrase problem — the user would go hunting
// for a passphrase issue that isn't the cause.
func TestFileStoreTruncatedBelowSaltIsCorruptNotWrongPassphrase(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	if err := os.WriteFile(p, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := openFile(p, []byte("any passphrase at all"))
	if err == nil {
		t.Fatal("expected an error for a truncated file")
	}
	var corrupt *CorruptFileError
	if !errors.As(err, &corrupt) {
		t.Fatalf("want a CorruptFileError, got %T: %v", err, err)
	}
	var decrypt *DecryptError
	if errors.As(err, &decrypt) {
		t.Fatal("a truncated file must not be reported as a wrong-passphrase DecryptError")
	}
}

// Same distinction, but truncated between the salt and a full nonce.
func TestFileStoreTruncatedBelowNonceIsCorruptNotWrongPassphrase(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	// saltSize (16) bytes of salt plus a few bytes: too short for a full
	// 12-byte GCM nonce to follow in a well-formed file... actually make it
	// exactly saltSize+3 so it's short on the nonce specifically.
	raw := make([]byte, saltSize+3)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := openFile(p, []byte("any passphrase at all"))
	if err == nil {
		t.Fatal("expected an error for a file too short to contain a nonce")
	}
	var corrupt *CorruptFileError
	if !errors.As(err, &corrupt) {
		t.Fatalf("want a CorruptFileError, got %T: %v", err, err)
	}
	var decrypt *DecryptError
	if errors.As(err, &decrypt) {
		t.Fatal("a truncated file must not be reported as a wrong-passphrase DecryptError")
	}
}

// I-3: the round-trip test alone would pass against a store that wrote
// plain JSON. Pin the actual security properties: owner-only permissions,
// the raw file not containing the plaintext token, and nonce freshness
// across writes (no deterministic reuse that would break GCM).
func TestFileStoreIsOwnerOnlyAndActuallyEncrypted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openFile(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	const token = "super-secret-token-value-xyz-123"
	if err := s.Set("atl:acme:jira:refresh", token); err != nil {
		t.Fatal(err)
	}

	// Owner-only is a different mechanism per platform (0600 vs. an
	// owner-only DACL); ownerfiletest asserts whichever one this platform
	// actually enforces. Asserting the mode bits here would have been an
	// assertion that can only fail on Windows, never pass.
	ownerfiletest.AssertOwnerOnly(t, p)

	first, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(first, []byte(token)) {
		t.Fatal("the raw file must not contain the plaintext token")
	}

	if err := s.Set("atl:acme:jira:refresh", token+"-v2"); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two successive writes must not produce identical file bytes (nonce reuse)")
	}
}

// I-4: the oversized-blob guard is only proven in the fake store elsewhere;
// prove it at the real enforcement point too.
func TestFileStoreBlobTooBigIsReported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openFile(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, MaxBlobBytes+1)
	for i := range big {
		big[i] = 'x'
	}
	if err := s.Set("atl:a:jira:access", string(big)); !errors.Is(err, ErrTooBig) {
		t.Fatalf("oversized blob: %v, want ErrTooBig", err)
	}
}

// N-2: Get must take a *shared* lock, not the exclusive one Set/Delete use.
// Hold an external shared lock on the same lock file (simulating a
// concurrent reader in another atl process) and confirm Get still succeeds
// promptly instead of blocking until the lock timeout — an exclusive lock
// would conflict with the held shared lock and force Get to wait it out.
func TestFileStoreGetUsesSharedLockNotExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openFile(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("atl:acme:jira:refresh", "tok"); err != nil {
		t.Fatal(err)
	}

	external := flock.New(p + ".lock")
	ok, err := external.TryRLock()
	if err != nil || !ok {
		t.Fatalf("could not take an external shared lock: ok=%v err=%v", ok, err)
	}
	defer external.Unlock()

	done := make(chan error, 1)
	go func() {
		_, err := s.Get("atl:acme:jira:refresh")
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Get under a concurrently held external shared lock: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Get blocked under a concurrently held external shared lock; it must take a shared lock itself, not the exclusive one Set/Delete use")
	}
}

// I-2: two independently opened stores against the same path (standing in
// for two atl processes) must not silently discard each other's write.
// Without the file lock + reload-before-persist, the second Set to finish
// would win with its own stale snapshot and erase the first key.
func TestFileStoreConcurrentSetsDoNotLoseWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	pass := []byte("shared passphrase for both writers")

	s1, err := openFile(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := openFile(p, pass)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	var err1, err2 error
	go func() {
		defer wg.Done()
		err1 = s1.Set("atl:a:jira:access", "tok-a")
	}()
	go func() {
		defer wg.Done()
		err2 = s2.Set("atl:a:jira:refresh", "tok-b")
	}()
	wg.Wait()
	if err1 != nil {
		t.Fatal(err1)
	}
	if err2 != nil {
		t.Fatal(err2)
	}

	reopened, err := openFile(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	va, err := reopened.Get("atl:a:jira:access")
	if err != nil || va != "tok-a" {
		t.Fatalf("access = %q, %v, want tok-a with no error", va, err)
	}
	vb, err := reopened.Get("atl:a:jira:refresh")
	if err != nil || vb != "tok-b" {
		t.Fatalf("refresh = %q, %v, want tok-b with no error", vb, err)
	}
}
