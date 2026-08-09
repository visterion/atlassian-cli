package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const sample = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    email: viktor@example.com
    future_field_from_a_newer_atl: keep-me
    products:
      jira:
        credential_kind: api-token
`

func TestLoadSaveRoundTripPreservesUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(p, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if f.CurrentContext != "acme" {
		t.Fatalf("current-context = %q", f.CurrentContext)
	}
	if err := f.Save(p); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(p)
	if !strings.Contains(string(out), "future_field_from_a_newer_atl") {
		t.Fatal("an older atl dropped a newer atl's field; that is silent credential loss")
	}
}

const twoContexts = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    email: viktor@example.com
    future_field_from_a_newer_atl: keep-me
    products:
      jira:
        credential_kind: api-token
  beta:
    site: beta.atlassian.net
    email: beta@example.com
`

// TestSavePrunesRemovals pins both directions of C-1 in the same test: a
// deleted context and a cleared scalar must actually disappear from disk
// (append-only Save cannot support `atl context delete` / `atl logout
// --purge`), while an unknown key nested inside a context that survives
// must still be carried through (the original round-trip guarantee). A
// pruning implementation that satisfies only one of these would fail here.
func TestSavePrunesRemovals(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(p, []byte(twoContexts), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate `atl context delete beta` and clearing acme's email on logout.
	delete(f.Contexts, "beta")
	f.Contexts["acme"].Email = ""
	if err := f.Save(p); err != nil {
		t.Fatal(err)
	}

	out, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)

	if strings.Contains(s, "beta") {
		t.Fatalf("deleted context 'beta' is still on disk after Save; Save is append-only:\n%s", s)
	}
	if strings.Contains(s, "viktor@example.com") {
		t.Fatalf("cleared email is still on disk after Save; Save is append-only:\n%s", s)
	}
	if !strings.Contains(s, "future_field_from_a_newer_atl") {
		t.Fatal("pruning dropped an unknown key nested inside a surviving context; that is silent credential loss from the other direction")
	}
}

func TestSaveIsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	f := &File{Version: 1, Contexts: map[string]*Context{}}
	if err := f.Save(p); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("permissions = %o, want 600 (credential_exec is a code path)", perm)
	}
}

func TestNewerVersionAborts(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	os.WriteFile(p, []byte("version: 99\ncontexts: {}\n"), 0o600)
	_, err := Load(p)
	if err == nil {
		t.Fatal("a config written by a newer atl must abort, not be guessed at")
	}
	msg := err.Error()
	if !strings.Contains(msg, p) {
		t.Fatalf("error must name the file path, got: %v", err)
	}
	if !strings.Contains(msg, "99") {
		t.Fatalf("error must name the version found in the file (99), got: %v", err)
	}
	if !strings.Contains(msg, strconv.Itoa(SchemaVersion)) {
		t.Fatalf("error must name the version this build supports (%d), got: %v", SchemaVersion, err)
	}
}

func TestCorruptConfigErrorsNotPanics(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	os.WriteFile(p, []byte("version: 1\ncontexts: [this is not a map\n"), 0o600)
	_, err := Load(p)
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if !strings.Contains(err.Error(), p) {
		t.Fatalf("error must name the file path, got: %v", err)
	}
}
