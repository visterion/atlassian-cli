package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// N-1: same "create if absent" guarantee as the file store — see
// TestFileStoreOpenCreatesMissingDirectory.
func TestPlaintextStoreOpenCreatesMissingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does", "not", "exist", "yet")
	p := filepath.Join(dir, "creds")
	s, err := openPlaintext(p)
	if err != nil {
		t.Fatalf("openPlaintext into a missing directory: %v", err)
	}
	if err := s.Set("atl:acme:jira:refresh", "tok"); err != nil {
		t.Fatal(err)
	}
	v, err := s.Get("atl:acme:jira:refresh")
	if err != nil || v != "tok" {
		t.Fatalf("Get = %q, %v", v, err)
	}
}

func TestPlaintextStoreRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openPlaintext(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(Key("acme", "jira", KindAccess), "tok"); err != nil {
		t.Fatal(err)
	}
	reopened, err := openPlaintext(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := reopened.Get(Key("acme", "jira", KindAccess))
	if err != nil || v != "tok" {
		t.Fatalf("Get = %q, %v", v, err)
	}
}

func TestPlaintextStoreNotFound(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openPlaintext(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("atl:missing:jira:access"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() = %v, want ErrNotFound", err)
	}
}

func TestPlaintextStoreListPrefix(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openPlaintext(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(Key("acme", "jira", KindAccess), "tok1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(Key("acme", "confluence", KindAccess), "tok2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(Key("other", "jira", KindAccess), "tok3"); err != nil {
		t.Fatal(err)
	}
	got, err := s.List("atl:acme:")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("List(%q) = %v, want 2 entries", "atl:acme:", got)
	}
}

func TestPlaintextStoreIsOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openPlaintext(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(Key("acme", "jira", KindAccess), "tok"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("permissions = %o, want 0600", perm)
	}
}

func TestPlaintextStoreBlobTooBigIsReported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	s, err := openPlaintext(p)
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
