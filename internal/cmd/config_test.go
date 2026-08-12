package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
)

func configPath(t *testing.T) string {
	t.Helper()
	p, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestConfigSetPreservesUnknownKeys is §7 P1 #40 seen from the command
// level: `atl config set` must never be the reason a field written by a
// newer atl disappears (spec §4.2).
func TestConfigSetPreservesUnknownKeys(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
future_field: written-by-a-newer-atl
contexts:
  acme:
    site: acme.atlassian.net
    email: me@example.com
    nested_future: also-from-the-future
`)
	t.Setenv("ATL_CONTEXT", "")

	root := testRoot(t, NewConfigCommand())
	if _, _, err := runCommand(t, root, "", "config", "set", "contexts.acme.email", "new@example.com"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(configPath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"future_field", "written-by-a-newer-atl", "nested_future", "also-from-the-future", "new@example.com"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%q is missing from the rewritten config:\n%s", want, raw)
		}
	}
}

func TestConfigGetSetUnsetRoundTrip(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")

	root := testRoot(t, NewConfigCommand())
	out, _, err := runCommand(t, root, "", "config", "get", "contexts.acme.site")
	if err != nil || strings.TrimSpace(out) != "acme.atlassian.net" {
		t.Fatalf("get = %q, %v", out, err)
	}

	root = testRoot(t, NewConfigCommand())
	if _, _, err := runCommand(t, root, "", "config", "set", "contexts.acme.cloud_id", "cid-new"); err != nil {
		t.Fatal(err)
	}
	if got := loadWrittenConfig(t).Contexts["acme"].CloudID; got != "cid-new" {
		t.Fatalf("cloud_id = %q", got)
	}

	root = testRoot(t, NewConfigCommand())
	if _, _, err := runCommand(t, root, "", "config", "unset", "contexts.acme.cloud_id"); err != nil {
		t.Fatal(err)
	}
	if got := loadWrittenConfig(t).Contexts["acme"].CloudID; got != "" {
		t.Fatalf("cloud_id after unset = %q", got)
	}
}

// TestConfigSetValidatesValuesThatMeanSomething: token_base and
// credential_kind are read back by target.go to decide where a request
// goes and how it is signed. A value neither understands would send every
// later request to a base nobody chose.
func TestConfigSetValidatesValuesThatMeanSomething(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")

	cases := [][]string{
		{"config", "set", "contexts.acme.products.jira.token_base", "elsewhere"},
		{"config", "set", "contexts.acme.products.jira.credential_kind", "magic"},
		{"config", "set", "contexts.acme.products.gitlab.credential_kind", "api-token"},
		{"config", "set", "current-context", "nope"},
		{"config", "set", "contexts.typo.site", "x.atlassian.net"},
		{"config", "set", "nonsense", "value"},
		{"config", "get", "nonsense"},
	}
	for _, args := range cases {
		root := testRoot(t, NewConfigCommand())
		_, _, err := runCommand(t, root, "", args...)
		if exitcode.From(err) != exitcode.Error {
			t.Errorf("%v: exit %d, want 1 (%v)", args, exitcode.From(err), err)
		}
	}
	// None of the above may have changed anything.
	cfg := loadWrittenConfig(t)
	if cfg.CurrentContext != "acme" {
		t.Fatalf("current-context = %q", cfg.CurrentContext)
	}
	if got := cfg.Contexts["acme"].Products["jira"].TokenBase; got != tokenBaseSite {
		t.Fatalf("token_base = %q", got)
	}
	if _, ok := cfg.Contexts["typo"]; ok {
		t.Fatal("a typo'd context name must not create a context")
	}
}

// TestConfigSetCredentialKindExecIsRejectedWithGuidance guards the spec
// correction: an earlier draft listed "exec" as a fourth credential_kind
// value, which contradicted the very next rule (the scheme is derived from
// credential_kind, and "exec" answers neither Basic nor Bearer).
// credential_exec is a token source layered on top of api-token or
// atlassian-oauth, not a kind of its own, and `atl config set` must say so
// rather than silently accepting the old shape.
func TestConfigSetCredentialKindExecIsRejectedWithGuidance(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")

	root := testRoot(t, NewConfigCommand())
	_, stderr, err := runCommand(t, root, "", "config", "set", "contexts.acme.products.jira.credential_kind", "exec")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1", exitcode.From(err))
	}
	msg := err.Error() + stderr
	if !strings.Contains(msg, "credential_exec") {
		t.Fatalf("message must point at credential_exec as the correct shape, got %q", msg)
	}
	if !strings.Contains(msg, "api-token") || !strings.Contains(msg, "atlassian-oauth") {
		t.Fatalf("message must name the valid credential_kind values, got %q", msg)
	}

	cfg := loadWrittenConfig(t)
	if got := cfg.Contexts["acme"].Products["jira"].CredentialKind; got != "api-token" {
		t.Fatalf("credential_kind was changed to %q despite the rejection", got)
	}
}

// TestConfigSetRefusesACredentialKindTheProductCannotHave is fix round 5's
// NEW-3 regression test. The kind list was validated but never paired with
// the product, so `credential_kind: bitbucket-oauth` on jira was accepted.
// Since round 4 the renew routing reads credential_kind, which turned that
// nonsensical config into a live cross-provider secret disclosure:
// `atl login --renew --product jira --client-secret-stdin` took the
// Bitbucket route, which ignores --product entirely, and posted the
// Atlassian client secret to bitbucket.org as HTTP Basic auth. The
// pairing, not the exit code, is the point — so the test also proves the
// legal pairings still go through.
func TestConfigSetRefusesACredentialKindTheProductCannotHave(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")

	illegal := [][]string{
		{"contexts.acme.products.jira.credential_kind", kindBitbucketOAuth},
		{"contexts.acme.products.confluence.credential_kind", kindBitbucketOAuth},
		{"contexts.acme.products.bitbucket.credential_kind", kindAtlassianOAuth},
	}
	for _, kv := range illegal {
		_, stderr, err := runCommand(t, testRoot(t, NewConfigCommand()), "", "config", "set", kv[0], kv[1])
		if exitcode.From(err) != exitcode.Error {
			t.Fatalf("%v: exit %d, want 1", kv, exitcode.From(err))
		}
		if msg := err.Error() + stderr; !strings.Contains(msg, kv[1]) {
			t.Fatalf("%v: the refusal must name the kind it rejected, got %q", kv, msg)
		}
	}
	if got := loadWrittenConfig(t).Contexts["acme"].Products["jira"].CredentialKind; got != kindAPIToken {
		t.Fatalf("credential_kind = %q despite the rejection", got)
	}

	legal := [][]string{
		{"contexts.acme.products.jira.credential_kind", kindAtlassianOAuth},
		{"contexts.acme.products.bitbucket.credential_kind", kindBitbucketOAuth},
		{"contexts.acme.products.bitbucket.credential_kind", kindAPIToken},
		{"contexts.acme.products.jira.credential_kind", kindAPIToken},
	}
	for _, kv := range legal {
		if _, _, err := runCommand(t, testRoot(t, NewConfigCommand()), "", "config", "set", kv[0], kv[1]); err != nil {
			t.Fatalf("%v must be accepted: %v", kv, err)
		}
	}
}

func TestConfigListNamesEveryKnownKey(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	root := testRoot(t, NewConfigCommand())
	out, _, err := runCommand(t, root, "", "config", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	for _, key := range []string{
		"current-context",
		"contexts.acme.site",
		"contexts.acme.email",
		"contexts.acme.products.jira.credential_kind",
		"contexts.acme.products.jira.token_base",
		"contexts.other.site",
	} {
		if _, ok := got[key]; !ok {
			t.Errorf("config list does not report %q", key)
		}
	}
	// A credential must never be reachable through the config surface.
	for k, v := range got {
		if strings.Contains(k, "token") && strings.Contains(strings.ToLower(v), "secret") {
			t.Errorf("config list exposed something secret-looking: %s=%s", k, v)
		}
	}
}

// TestConfigCommandsSurviveABrokenConfig: an unparsable or too-new config
// is exit 1 with the path named, never a panic (spec §4.2).
func TestConfigCommandsSurviveABrokenConfig(t *testing.T) {
	for _, body := range []string{
		"version: 99\ncontexts:\n  acme:\n    site: acme.atlassian.net\n",
		"version: 1\ncontexts:\n  acme:\n   site: \"unterminated\n",
	} {
		writeConfig(t, body)
		t.Setenv("ATL_CONTEXT", "")
		root := testRoot(t, NewConfigCommand())
		_, _, err := runCommand(t, root, "", "config", "list")
		if exitcode.From(err) != exitcode.Error {
			t.Fatalf("exit %d, want 1 for %q", exitcode.From(err), body)
		}
		if !strings.Contains(err.Error(), filepath.Base(configPath(t))) {
			t.Fatalf("the error must name the file: %v", err)
		}
	}
}
