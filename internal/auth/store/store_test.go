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

// The key shapes are an external contract: they are what a user sees in
// their keyring, what `atl context delete --orphans` parses, and what
// spec §4.4 fixes. Asserting the literal strings is the point — a
// refactor that changes them silently strands every credential already
// stored under the old name.
func TestKeyShapes(t *testing.T) {
	if got := Key("acme", "jira", KindRefresh); got != "atl:acme:jira:refresh" {
		t.Fatalf("API-token key = %q", got)
	}
	// OAuth keys carry the "oauth" marker and a client-id fingerprint
	// instead of a product: one 3LO grant covers every product it was
	// granted for, so storing it per product would let one product rotate
	// the token out from under another (spec §4.4, review C-1).
	if got := OAuthKey("acme", "abcdef123456", KindAccess); got != "atl:acme:oauth:abcdef123456:access" {
		t.Fatalf("OAuth key = %q", got)
	}
	if got := Fingerprint("client-1"); len(got) != 12 {
		t.Fatalf("fingerprint %q must be 12 hex characters, bounded and ':'-free whatever the client id looks like", got)
	}
	if Fingerprint("client-1") == Fingerprint("client-2") {
		t.Fatal("two apps in one context must not share a key")
	}
	first, second := Fingerprint("client-1"), Fingerprint("client-1")
	if first != second {
		t.Fatal("the fingerprint must be stable across runs, or every invocation loses the credential")
	}
}
