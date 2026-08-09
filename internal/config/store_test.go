package config

import (
	"os"
	"path/filepath"
	"reflect"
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
    credential_exec:
      command: op
      args:
        - --old-secret-flag
      env:
        STALE_ENV_VAR: stale-value
  beta:
    site: beta.atlassian.net
    email: beta@example.com
`

// TestSavePrunesRemovals pins three requirements in one test: a deleted
// context and a cleared scalar must actually disappear from disk
// (append-only Save cannot support `atl context delete` / `atl logout
// --purge`); clearing sub-fields of credential_exec — the code-execution
// path 0600 exists for — must remove them too, not just top-level context
// fields (N-1); and an unknown key nested inside a context that survives
// must still be carried through (the original round-trip guarantee). A
// pruning implementation that satisfies only some of these would fail here.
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

	// Simulate `atl context delete beta`, clearing acme's email on logout,
	// and rotating acme's credential_exec to drop its old args/env.
	delete(f.Contexts, "beta")
	f.Contexts["acme"].Email = ""
	f.Contexts["acme"].CredentialExec.Args = nil
	f.Contexts["acme"].CredentialExec.Env = nil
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
	if strings.Contains(s, "--old-secret-flag") {
		t.Fatalf("cleared credential_exec.args is still on disk after Save; the next Load re-arms it with stale arguments:\n%s", s)
	}
	if strings.Contains(s, "STALE_ENV_VAR") || strings.Contains(s, "stale-value") {
		t.Fatalf("cleared credential_exec.env is still on disk after Save; the next Load re-arms it with stale environment:\n%s", s)
	}
	if !strings.Contains(s, "command: op") {
		t.Fatal("credential_exec.command, which was not cleared, was dropped along with args/env")
	}
	if !strings.Contains(s, "future_field_from_a_newer_atl") {
		t.Fatal("pruning dropped an unknown key nested inside a surviving context; that is silent credential loss from the other direction")
	}
}

// TestKnownKeyAllowlistsMatchSchemaFields guards against the drift that
// caused N-1: pruneKnown's allowlists (knownContextKeys etc.) are hand-kept
// and encode both which keys are known and how deep pruning goes. A struct
// field added without a matching allowlist entry silently stops being
// prunable — a cleared value for it would survive on disk exactly like the
// credential_exec sub-fields did before this fix. This test fails the
// moment the schema and an allowlist disagree, in either direction.
func TestKnownKeyAllowlistsMatchSchemaFields(t *testing.T) {
	cases := []struct {
		name  string
		typ   reflect.Type
		known []string
	}{
		{"File", reflect.TypeOf(File{}), knownFileKeys},
		{"Context", reflect.TypeOf(Context{}), knownContextKeys},
		{"Product", reflect.TypeOf(Product{}), knownProductKeys},
		{"ExecSpec", reflect.TypeOf(ExecSpec{}), knownExecKeys},
		{"OAuthSpec", reflect.TypeOf(OAuthSpec{}), knownOAuthKeys},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := map[string]bool{}
			for i := 0; i < c.typ.NumField(); i++ {
				tag := c.typ.Field(i).Tag.Get("yaml")
				if tag == "" || tag == "-" {
					continue
				}
				name := strings.Split(tag, ",")[0]
				if name == "" {
					continue
				}
				want[name] = true
			}
			got := map[string]bool{}
			for _, k := range c.known {
				got[k] = true
			}
			for k := range want {
				if !got[k] {
					t.Errorf("%s: struct field %q has no pruning allowlist entry; a cleared value for it will silently survive Save", c.name, k)
				}
			}
			for k := range got {
				if !want[k] {
					t.Errorf("%s: pruning allowlist has stale entry %q with no matching struct field", c.name, k)
				}
			}
		})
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
