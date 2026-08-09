package config

import (
	"os"
	"path/filepath"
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
	if _, err := Load(p); err == nil {
		t.Fatal("a config written by a newer atl must abort, not be guessed at")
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
