package store

import (
	"errors"
	"path/filepath"
	"testing"
)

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
