package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/visterion/atlassian-cli/internal/ownerfile/ownerfiletest"
)

const sample = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    email: user@example.com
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
    email: user@example.com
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
	if strings.Contains(s, "user@example.com") {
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

// TestSavePrunesOneEnvVarKeepsSibling exercises overwriteFlatMap's actual
// reason for existing (N-3): TestSavePrunesRemovals only clears Env
// wholesale to nil, which pruneKeys already handles by deleting the whole
// "env" key — that alone can't tell a working overwriteFlatMap apart from
// a no-op stub. This removes one of two env vars and keeps the other,
// which only a real key-by-key replace (not mergeInto's add/overwrite-only
// recursive merge) gets right.
func TestSavePrunesOneEnvVarKeepsSibling(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	src := `version: 1
contexts:
  acme:
    credential_exec:
      command: op
      env:
        KEEP_ME: keep-value
        REMOVE_ME: remove-value
`
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}

	delete(f.Contexts["acme"].CredentialExec.Env, "REMOVE_ME")
	if err := f.Save(p); err != nil {
		t.Fatal(err)
	}

	out, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "REMOVE_ME") || strings.Contains(s, "remove-value") {
		t.Fatalf("removed env var is still on disk after Save:\n%s", s)
	}
	if !strings.Contains(s, "KEEP_ME") || !strings.Contains(s, "keep-value") {
		t.Fatalf("sibling env var was dropped along with the removed one:\n%s", s)
	}
}

// TestExecSpecTimeoutRoundTripsAsDurationString pins the requirement behind
// N-5: the project's documented config format uses "10s"-style durations,
// and this must parse and round-trip, not silently degrade to raw
// nanoseconds. N-5 assumed ExecSpec.Timeout being a plain time.Duration
// meant it couldn't; verified against gopkg.in/yaml.v3 v3.0.1 (the actual
// dependency, see decode.go's isDuration handling and encode.go's
// `case time.Duration: e.stringv(tag, reflect.ValueOf(value.String()))`)
// that a plain time.Duration field already both parses "10s" on read and
// writes "10s" on save — no custom wrapper type was needed. This test
// exists so a future yaml.v3 upgrade that changed that behavior would be
// caught immediately instead of silently breaking the documented format.
func TestExecSpecTimeoutRoundTripsAsDurationString(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	src := `version: 1
contexts:
  acme:
    credential_exec:
      command: op
      timeout: 10s
`
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	got := f.Contexts["acme"].CredentialExec.Timeout
	if got != 10*time.Second {
		t.Fatalf("timeout = %v, want 10s", got)
	}
	if err := f.Save(p); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "timeout: 10s") {
		t.Fatalf("Save did not write the documented duration format, got:\n%s", out)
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

// nestedPruneSteps lists every struct-or-map-of-struct field in the schema,
// spelled as "TypeName.FieldName", that pruneKnown actually recurses into
// with a further prune step (whether via a dedicated knownXKeys allowlist
// like Context.CredentialExec, or via the hand-written contexts/products
// map walk in pruneKnown itself). TestPruneDepthCoversNestedStructFields
// uses it to close N-4: TestKnownKeyAllowlistsMatchSchemaFields only checks
// that a struct's *own* fields have allowlist entries, so it would stay
// green if a brand new struct-valued field (e.g. another *Spec under
// Product) were added to an allowlist without any pruning logic ever being
// wired up for its own sub-fields — the exact shape of N-1.
var nestedPruneSteps = map[string]bool{
	"File.Contexts":          true, // contexts map walk in pruneKnown
	"Context.Products":       true, // products map walk in pruneKnown
	"Context.CredentialExec": true, // knownExecKeys
	"Product.OAuth":          true, // knownOAuthKeys
}

func TestPruneDepthCoversNestedStructFields(t *testing.T) {
	schemaPkg := reflect.TypeOf(File{}).PkgPath()
	visited := map[reflect.Type]bool{}
	var walk func(typ reflect.Type)
	walk = func(typ reflect.Type) {
		if typ.Kind() == reflect.Ptr {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || visited[typ] {
			return
		}
		visited[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			tag := field.Tag.Get("yaml")
			if tag == "" || tag == "-" {
				continue
			}

			ft := field.Type
			var nested reflect.Type
			switch ft.Kind() {
			case reflect.Struct:
				nested = ft
			case reflect.Ptr:
				if ft.Elem().Kind() == reflect.Struct {
					nested = ft.Elem()
				}
			case reflect.Map:
				et := ft.Elem()
				if et.Kind() == reflect.Ptr && et.Elem().Kind() == reflect.Struct {
					nested = et.Elem()
				} else if et.Kind() == reflect.Struct {
					nested = et
				}
			}
			// Only schema-package structs count: time.Time (used for the
			// *_at fields) is a struct too, but it's an opaque external
			// leaf value, not a nesting level pruneKnown needs to walk.
			if nested == nil || nested.PkgPath() != schemaPkg {
				continue
			}

			key := typ.Name() + "." + field.Name
			if !nestedPruneSteps[key] {
				t.Errorf("%s is a struct-valued field with no registered nested prune step in pruneKnown; a cleared sub-field of it would silently survive Save (the N-1 shape of bug)", key)
			}
			walk(nested)
		}
	}
	walk(reflect.TypeOf(File{}))
}

func TestSaveIsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")
	f := &File{Version: 1, Contexts: map[string]*Context{}}
	if err := f.Save(p); err != nil {
		t.Fatal(err)
	}
	// credential_exec makes this file a code-execution path (§4.7), which
	// is why it must be owner-only — on Windows too, where that means an
	// owner-only DACL and not a mode bit.
	ownerfiletest.AssertOwnerOnly(t, p)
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
