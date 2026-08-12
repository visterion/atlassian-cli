package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// Three guards that were correct code with no discriminating test: each
// survived mutation with the whole suite green (final review X-10). One
// test each, written so the test fails *behaviourally* rather than merely
// failing to compile — a mutation that only breaks the build was never
// caught by anything.

// TestOrphanSweepSeesAnOAuthGrantWhoseContextLineWasDeleted pins
// keyContextName's five-part OAuth branch. An OAuth key is
// atl:{ctx}:oauth:{fingerprint}:{kind} — five fields, not the four an
// API-token key has — so dropping that branch makes keyContextName answer
// "not an atl key" for every stored grant. The consequence is not cosmetic:
// a grant left behind by a hand-deleted context line becomes invisible to
// both `atl auth status`'s orphan report and `atl context delete
// --orphans`, i.e. a refresh token nothing can find and nothing will ever
// remove.
func TestOrphanSweepSeesAnOAuthGrantWhoseContextLineWasDeleted(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)

	// A grant belonging to a context the config no longer knows, in the
	// exact layout store.OAuthKey writes.
	fp := store.Fingerprint("client-1")
	orphan := store.OAuthKey("ghost", fp, store.KindRefresh)
	if err := fake.Set(orphan, "a-refresh-token-fixture"); err != nil {
		t.Fatal(err)
	}

	out, _, _ := runCommand(t, testRoot(t, newAuthStatusCommand()), "", "status", "--json")
	if !strings.Contains(out, orphan) {
		t.Fatalf("a stored OAuth grant with no context line must be reported as an orphan, got %s", out)
	}

	if _, _, err := runCommand(t, testRoot(t, NewContextCommand()), "", "context", "delete", "--orphans"); err != nil {
		t.Fatal(err)
	}
	if _, err := fake.Get(orphan); err == nil {
		t.Fatal("--orphans must remove the grant it just reported; a refresh token nothing can find is one nothing will ever revoke")
	}
}

// TestRenewOnAnUnknownContextIsAnErrorNotAPanic pins renewSelectionKind's
// `cc == nil` arm. It is reached whenever --renew names a context the
// config does not have, and without it the very next line indexes
// cc.Products on a nil *config.Context — so the guard is the difference
// between the message loginContext prints and a panic at the process
// boundary. Nothing exercised it, because every other --renew test names a
// context that exists.
func TestRenewOnAnUnknownContextIsAnErrorNotAPanic(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	useFakeStore(t)

	root, _, _ := loginCmd(t, "", "--renew", "--context", "nosuch", "--product", "jira")
	err := root.Execute()
	if err == nil {
		t.Fatal("--renew on a context that does not exist must fail")
	}
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: naming a context that does not exist is a usage error, not an authentication failure (%v)", exitcode.From(err), err)
	}
	if !strings.Contains(err.Error(), "nosuch") {
		t.Fatalf("the message must name the context that does not exist: %v", err)
	}
}

// TestLoginReportsAnUnreadableConfigRatherThanProceeding pins runLogin's
// loadConfig error guard. Without it, cfg is nil and every later read of it
// panics — but only after the login has already prompted, so the user has
// handed over a credential before finding out atl could not read its own
// config. A config.yml written by a newer atl (a schema version this build
// does not understand) is the realistic way to get here, and it is exactly
// the case where proceeding would be wrong rather than merely noisy.
func TestLoginReportsAnUnreadableConfigRatherThanProceeding(t *testing.T) {
	writeConfig(t, "version: 999\ncontexts: {}\n")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	useFakeStore(t)

	root, _, _ := loginCmd(t, "a-fixture-api-token-long-enough\n",
		"--site", "acme.atlassian.net", "--email", "me@example.com", "--token-stdin")
	err := root.Execute()
	if err == nil {
		t.Fatal("a config this build cannot read must stop the login, not be written over")
	}
	if !strings.Contains(err.Error(), "schema version") {
		t.Fatalf("the message must say why the config could not be read: %v", err)
	}

	// And nothing was written: neither a credential nor a rewritten config.
	path := filepath.Join(configDir(t), "config.yml")
	raw, readErr := os.ReadFile(path) // #nosec G304 -- test-owned temp path
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(raw), "version: 999") {
		t.Fatalf("the config this build could not read must be left alone, got %s", raw)
	}
}
