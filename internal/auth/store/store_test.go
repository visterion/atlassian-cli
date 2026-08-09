package store

import (
	"errors"
	"testing"
)

func TestKeyFormat(t *testing.T) {
	got := Key("acme", "jira", KindRefresh)
	if got != "atl:acme:jira:refresh" {
		t.Fatalf("Key() = %q", got)
	}
}

func TestFakeRoundTripAndList(t *testing.T) {
	s := NewFake()
	if err := s.Set(Key("acme", "jira", KindAccess), "tok"); err != nil {
		t.Fatal(err)
	}
	v, err := s.Get(Key("acme", "jira", KindAccess))
	if err != nil || v != "tok" {
		t.Fatalf("Get = %q, %v", v, err)
	}
	keys, err := s.List("atl:acme:")
	if err != nil || len(keys) != 1 {
		t.Fatalf("List = %v, %v", keys, err)
	}
	if err := s.Delete(keys[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(keys[0]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v, want ErrNotFound", err)
	}
}

func TestBlobTooBigIsReported(t *testing.T) {
	s := NewFake()
	big := make([]byte, MaxBlobBytes+1)
	for i := range big {
		big[i] = 'x'
	}
	if err := s.Set("atl:a:jira:access", string(big)); !errors.Is(err, ErrTooBig) {
		t.Fatalf("oversized blob: %v, want ErrTooBig", err)
	}
}

func TestOpenUnknownModeFails(t *testing.T) {
	if _, err := Open(Selection{Mode: "magic"}); err == nil {
		t.Fatal("unknown store mode must fail loudly")
	}
}

func TestOpenFileWithoutPassphraseFails(t *testing.T) {
	_, err := Open(Selection{Mode: "file", Path: t.TempDir() + "/c"})
	if err == nil {
		t.Fatal("file store without a passphrase would be obfuscation, not encryption")
	}
}

func TestOpenFileWithEmptyPathFails(t *testing.T) {
	_, err := Open(Selection{Mode: "file", Path: "", Passphrase: []byte("some passphrase")})
	if err == nil {
		t.Fatal("file store with an empty path must fail at Open, not later at os.Rename")
	}
}

func TestOpenInsecureWithEmptyPathFails(t *testing.T) {
	_, err := Open(Selection{Mode: "insecure", Path: ""})
	if err == nil {
		t.Fatal("insecure store with an empty path must fail at Open, not later at os.Rename")
	}
}
