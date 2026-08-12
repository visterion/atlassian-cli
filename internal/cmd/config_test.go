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

// TestConfigSetRefusesTheSecurityKeys is the final review's C-1 half that
// closes the supported door. `atl config set` used to accept site,
// token_base and credential_kind, and three of those calls were a complete
// credential-exfiltration recipe: token_base=site plus a site the caller
// controls made the next request hand the stored token to that host, and
// credential_kind downgraded a 3LO context so that it would.
//
// Each refusal is checked for naming a way forward, and the config is
// checked for being unchanged — a refusal that still wrote the value would
// be worse than none.
func TestConfigSetRefusesTheSecurityKeys(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")

	refused := [][]string{
		{"contexts.acme.site", "localhost:8443"},
		{"contexts.acme.products.jira.token_base", tokenBaseGateway},
		{"contexts.acme.products.jira.credential_kind", kindAtlassianOAuth},
	}
	for _, kv := range refused {
		for _, verb := range []string{"set", "unset"} {
			args := []string{"config", verb, kv[0]}
			if verb == "set" {
				args = append(args, kv[1])
			}
			_, stderr, err := runCommand(t, testRoot(t, NewConfigCommand()), "", args...)
			if exitcode.From(err) != exitcode.Error {
				t.Fatalf("%v: exit %d, want 1", args, exitcode.From(err))
			}
			msg := err.Error() + stderr
			if len(backtickedCommands(msg)) == 0 {
				t.Fatalf("%v: the refusal must name the command that does this instead, got %q", args, msg)
			}
		}
	}

	cfg := loadWrittenConfig(t)
	if got := cfg.Contexts["acme"].Site; got != "acme.atlassian.net" {
		t.Fatalf("site = %q: a refused write must not happen", got)
	}
	if got := cfg.Contexts["acme"].Products["jira"].TokenBase; got != tokenBaseSite {
		t.Fatalf("token_base = %q: a refused write must not happen", got)
	}
	if got := cfg.Contexts["acme"].Products["jira"].CredentialKind; got != kindAPIToken {
		t.Fatalf("credential_kind = %q: a refused write must not happen", got)
	}
}

// TestConfigSetSiteRefusalAdvisesACommandThatWorks runs the advice instead
// of matching its wording: "advice that cannot work" is this project's
// second defect class, and a refusal pointing at a command atl does not
// have would be a new instance of it.
func TestConfigSetSiteRefusalAdvisesACommandThatWorks(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubCloudID(t, "cid-custom")

	_, stderr, err := runCommand(t, testRoot(t, NewConfigCommand()), "", "config", "set", "contexts.acme.site", "go.jira.acme.com")
	if err == nil {
		t.Fatal("setting the site through config set must be refused")
	}
	var advised string
	for _, c := range backtickedCommands(err.Error() + stderr) {
		if strings.HasPrefix(c, "atl context set-site") {
			advised = c
		}
	}
	if advised == "" {
		t.Fatalf("the refusal must point at atl context set-site, got %q", err.Error()+stderr)
	}

	// Run it exactly as printed, with the placeholder filled in. The
	// context has no stored credential here, so no confirmation is needed
	// and nothing is probed -- that path is covered by
	// TestContextSetSiteReprobesAndRebindsTheCredential.
	args := strings.Fields(strings.Replace(advised, "<host>", "go.jira.acme.com", 1))
	if args[0] != "atl" {
		t.Fatalf("advice %q does not start with atl", advised)
	}
	if _, _, err := runCommand(t, testRoot(t, NewContextCommand()), "", args[1:]...); err != nil {
		t.Fatalf("the advised command %q does not work: %v", advised, err)
	}
	if got := loadWrittenConfig(t).Contexts["acme"].Site; got != "go.jira.acme.com" {
		t.Fatalf("site = %q; the advised command must be the one that changes it", got)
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
