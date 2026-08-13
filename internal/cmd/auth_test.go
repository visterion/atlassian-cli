package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// No t.Parallel anywhere in this package: api_test.go swaps the
// process-global os.Stdout for a pty.

// testRoot wraps sub in a command carrying the same persistent flags the
// real root has (internal/cli.NewRoot), because --context and --json are
// registered there and the subcommands read them through cmd.Flags().
func testRoot(t *testing.T, sub ...*cobra.Command) *cobra.Command {
	t.Helper()
	r := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	r.PersistentFlags().String("context", "", "")
	r.PersistentFlags().Bool("json", false, "")
	RegisterStoreFlags(r.PersistentFlags())
	for _, s := range sub {
		r.AddCommand(s)
	}
	r.SetOut(new(bytes.Buffer))
	r.SetErr(new(bytes.Buffer))
	return r
}

// useFakeStore points every command's credential store at an in-memory
// fake for the duration of the test.
func useFakeStore(t *testing.T) store.Store {
	t.Helper()
	fake := store.NewFake()
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return fake, nil }
	t.Cleanup(func() { openStore = prev })
	return fake
}

// bindSite records the site binding an `atl login` writes next to a
// credential (final review C-1), so a test that seeds the store by hand
// produces the same state a real login leaves behind. Without it the
// credential is refused, which is the whole point of the binding.
func bindSite(t *testing.T, st store.Store, key, site string) {
	t.Helper()
	if err := st.Set(key, siteBindingValue(site)); err != nil {
		t.Fatal(err)
	}
}

func stubCloudID(t *testing.T, id string) {
	t.Helper()
	prev := fetchCloudID
	fetchCloudID = func(context.Context, *http.Client, string) (string, error) { return id, nil }
	t.Cleanup(func() { fetchCloudID = prev })
}

// stubProbe substitutes the credential probe and returns a pointer to the
// call counter, so a test can assert not only what was decided but how
// many round trips deciding it cost.
func stubProbe(t *testing.T, kind product.CredentialKind, err error) *int {
	t.Helper()
	calls := 0
	prev := probeCredentialKind
	probeCredentialKind = func(context.Context, *http.Client, product.Product, string, string, auth.Authenticator) (product.CredentialKind, error) {
		calls++
		return kind, err
	}
	t.Cleanup(func() { probeCredentialKind = prev })
	return &calls
}

// stubProbeRecordingSite is stubProbe that also records which site each
// call was aimed at, so a test can assert that a credential was re-verified
// against the *new* host rather than merely reclassified.
func stubProbeRecordingSite(t *testing.T, kind product.CredentialKind) *[]string {
	t.Helper()
	var sites []string
	prev := probeCredentialKind
	probeCredentialKind = func(_ context.Context, _ *http.Client, _ product.Product, site, _ string, _ auth.Authenticator) (product.CredentialKind, error) {
		sites = append(sites, site)
		return kind, nil
	}
	t.Cleanup(func() { probeCredentialKind = prev })
	return &sites
}

// probedCredential is one probe call seen from the outside: the host it
// was aimed at and the Authorization header the authenticator it was given
// actually produces. Recording both is what lets a test compare a message's
// promise ("that sends a *new* token there") against what happens.
type probedCredential struct {
	site       string
	credential string
}

// stubProbeRecordingCredential is stubProbeRecordingSite that also applies
// the authenticator to a request, so the credential travelling to that host
// is observable rather than assumed.
func stubProbeRecordingCredential(t *testing.T, kind product.CredentialKind) *[]probedCredential {
	t.Helper()
	var seen []probedCredential
	prev := probeCredentialKind
	probeCredentialKind = func(_ context.Context, _ *http.Client, _ product.Product, site, _ string, a auth.Authenticator) (product.CredentialKind, error) {
		got := probedCredential{site: site}
		if a != nil {
			req, err := http.NewRequest(http.MethodGet, "https://"+site+"/probe", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(req); err != nil {
				t.Fatal(err)
			}
			raw := req.Header.Get("Authorization")
			if rest, ok := strings.CutPrefix(raw, "Basic "); ok {
				dec, err := base64.StdEncoding.DecodeString(rest)
				if err != nil {
					t.Fatal(err)
				}
				raw = string(dec)
			}
			got.credential = raw
		}
		seen = append(seen, got)
		return kind, nil
	}
	t.Cleanup(func() { probeCredentialKind = prev })
	return &seen
}

func loadWrittenConfig(t *testing.T) *config.File {
	t.Helper()
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func runCommand(t *testing.T, root *cobra.Command, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errBuf.String(), err
}

// TestLoginRecordsTokenBaseSoLaterRunsDoNotProbe closes the loop Task 7
// left open: target.go resolves the base from products.*.token_base and
// falls back to the probe when it is empty, and until this task nothing
// ever wrote that field — so every invocation paid for one or two probe
// round trips. Asserting only "the config contains token_base" would not
// prove the saving, so the second half of this test runs the real
// resolveTarget against the config login just wrote and fails if the probe
// is reached at all.
func TestLoginRecordsTokenBaseSoLaterRunsDoNotProbe(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	stubCloudID(t, "cid-42")
	probes := stubProbe(t, product.KindScopedToken, nil)

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--site", "acme.atlassian.net", "--email", "me@example.com",
		"--product", "jira", "--token-stdin", "--token-expires-in", "30"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if *probes != 1 {
		t.Fatalf("login probed %d times, want exactly 1", *probes)
	}

	cfg := loadWrittenConfig(t)
	cc := cfg.Contexts["acme"]
	if cc == nil {
		t.Fatal("login did not create the context derived from the site host")
	}
	if cfg.CurrentContext != "acme" {
		t.Fatalf("current-context = %q, want the freshly created context", cfg.CurrentContext)
	}
	pc := cc.Products["jira"]
	if pc == nil || pc.CredentialKind != kindAPIToken {
		t.Fatalf("jira credential_kind = %+v, want api-token", pc)
	}
	if pc.TokenBase != tokenBaseGateway {
		t.Fatalf("token_base = %q, want %q: the probe's answer must be written down", pc.TokenBase, tokenBaseGateway)
	}
	if got, err := fake.Get(store.Key("acme", "jira", store.KindRefresh)); err != nil || got != "s3cret-fixture-token" {
		t.Fatalf("stored credential = %q, %v", got, err)
	}

	// The payoff: the next invocation resolves the same base without a
	// single request. noProbe fails the test if the probe is reached.
	noProbe(t)
	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if target.BaseURL != "https://api.atlassian.com/ex/jira/cid-42" {
		t.Fatalf("base = %q, want the recorded gateway base", target.BaseURL)
	}
}

// TestLoginClassicTokenRecordsTheSiteBase is the other half of the probe's
// answer. Without it, a fixture recording "gateway" would satisfy both
// arms of the mapping and prove neither.
func TestLoginClassicTokenRecordsTheSiteBase(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubCloudID(t, "cid-42")
	stubProbe(t, product.KindClassicToken, nil)

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--site", "acme.atlassian.net", "--email", "me@example.com",
		"--product", "jira", "--token-stdin"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if got := loadWrittenConfig(t).Contexts["acme"].Products["jira"].TokenBase; got != tokenBaseSite {
		t.Fatalf("token_base = %q, want %q", got, tokenBaseSite)
	}
}

// TestLoginProbeRejectionPersistsNothing is spec §4.3: when the credential
// is rejected against every candidate base, nothing is classified and
// nothing is persisted — otherwise a typo'd email would be frozen into the
// config as a credential kind and every later call would run into it.
func TestLoginProbeRejectionPersistsNothing(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	stubCloudID(t, "cid-42")
	// The first product probes clean and the second is rejected. A probe
	// that failed on the very first product would let an implementation
	// that stores each credential as soon as its own probe returns pass
	// this test unnoticed (found by mutation): nothing would have been
	// stored yet when the failure arrived.
	calls := 0
	prevProbe := probeCredentialKind
	probeCredentialKind = func(context.Context, *http.Client, product.Product, string, string, auth.Authenticator) (product.CredentialKind, error) {
		calls++
		if calls == 1 {
			return product.KindScopedToken, nil
		}
		return "", exitcode.NewAuth(errNotLoggedIn{})
	}
	t.Cleanup(func() { probeCredentialKind = prevProbe })

	root := testRoot(t, NewLoginCommand())
	_, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--site", "acme.atlassian.net", "--email", "me@example.com",
		"--product", "jira", "--product", "confluence", "--token-stdin")
	if exitcode.From(err) != exitcode.Auth {
		t.Fatalf("exit %d, want 4: %v", exitcode.From(err), err)
	}
	if cfg := loadWrittenConfig(t); len(cfg.Contexts) != 0 {
		t.Fatalf("a rejected login wrote %d contexts, want none", len(cfg.Contexts))
	}
	if keys, _ := fake.List("atl:"); len(keys) != 0 {
		t.Fatalf("a rejected login stored %v, want nothing", keys)
	}
}

// TestLoginRollsBackTheStoredTokenWhenTheConfigWriteFails is review round
// 1's I-1: a lock timeout or a failed save returns exit 1 while the token
// already sits in the store under a context that does not exist — a failed
// login that silently creates an orphan credential, which the next `atl
// auth status` then reports as a mystery.
func TestLoginRollsBackTheStoredTokenWhenTheConfigWriteFails(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	stubCloudID(t, "cid-42")
	stubProbe(t, product.KindScopedToken, nil)

	prevSave := saveConfigFile
	saveConfigFile = func(*config.File, string) error { return errors.New("disk full") }
	t.Cleanup(func() { saveConfigFile = prevSave })

	root := testRoot(t, NewLoginCommand())
	_, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--site", "acme.atlassian.net", "--email", "me@example.com",
		"--product", "jira", "--product", "confluence", "--token-stdin")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: %v", exitcode.From(err), err)
	}
	if keys, _ := fake.List("atl:"); len(keys) != 0 {
		t.Fatalf("a failed login left %v in the store", keys)
	}
}

// TestFailedReLoginRestoresThePreviousCredential is review round 2's N-1.
// On a re-login — `--renew`, or any second login to an existing context —
// the Set overwrote a working credential, so an unconditional rollback
// deleted it. A lock timeout caused by a concurrent atl would then have
// turned into a silent logout of a context that is still in the config:
// strictly worse than not having attempted the login at all.
func TestFailedReLoginRestoresThePreviousCredential(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	stubProbe(t, product.KindClassicToken, nil)

	first := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, first, "old-token\n",
		"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com", "--token-stdin"); err != nil {
		t.Fatal(err)
	}
	// A cached access token from the working session, which the rollback
	// has to put back too — the login deletes it on the way in.
	if err := fake.Set(store.Key("bb", "bitbucket", store.KindAccess), "cached-access"); err != nil {
		t.Fatal(err)
	}

	prevSave := saveConfigFile
	saveConfigFile = func(*config.File, string) error { return errors.New("another atl holds the lock") }
	t.Cleanup(func() { saveConfigFile = prevSave })

	second := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, second, "new-token\n", "login", "--context", "bb", "--renew", "--token-stdin"); err == nil {
		t.Fatal("the failed save must be reported")
	}

	got, err := fake.Get(store.Key("bb", "bitbucket", store.KindRefresh))
	if err != nil {
		t.Fatalf("the previous credential was destroyed by a failed re-login: %v", err)
	}
	if got != "old-token" {
		t.Fatalf("credential = %q, want the previous working token restored", got)
	}
	if got, err := fake.Get(store.Key("bb", "bitbucket", store.KindAccess)); err != nil || got != "cached-access" {
		t.Fatalf("cached access token = %q, %v; want the state the login found", got, err)
	}
}

// TestLoginSetFailureMidLoopRestoresWhatWasThere covers the other rollback
// trigger, which had no test of its own: the store refusing a write
// partway through a multi-product login.
func TestLoginSetFailureMidLoopRestoresWhatWasThere(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	inner := store.NewFake()
	if err := inner.Set(store.Key("acme", "jira", store.KindRefresh), "old-jira"); err != nil {
		t.Fatal(err)
	}
	failing := &failingStore{Store: inner, failOn: store.Key("acme", "confluence", store.KindRefresh)}
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return failing, nil }
	t.Cleanup(func() { openStore = prev })
	stubCloudID(t, "cid-1")
	stubProbe(t, product.KindClassicToken, nil)

	root := testRoot(t, NewLoginCommand())
	_, _, err := runCommand(t, root, "new-token\n",
		"login", "--context", "acme", "--site", "acme.atlassian.net", "--email", "me@example.com",
		"--product", "jira", "--product", "confluence", "--token-stdin")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: %v", exitcode.From(err), err)
	}
	if got, err := inner.Get(store.Key("acme", "jira", store.KindRefresh)); err != nil || got != "old-jira" {
		t.Fatalf("jira credential = %q, %v; a half-finished login must restore what it overwrote", got, err)
	}
}

// unreadableGetStore answers every Get with an error that is *not*
// ErrNotFound — a file store that cannot decrypt, or a keyring erroring
// transiently. Writes succeed. It is the shape review round 3's N-4 is
// about: treating that read failure as "the key was absent" makes the
// rollback delete a credential that did exist, and silently, since the
// read error is discarded.
type unreadableGetStore struct{ store.Store }

func (unreadableGetStore) Get(string) (string, error) {
	return "", errors.New("cannot decrypt the credential file")
}

func TestFailedLoginLeavesAnUnreadableKeyAlone(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	inner := store.NewFake()
	key := store.Key("bb", "bitbucket", store.KindRefresh)
	if err := inner.Set(key, "still-valid"); err != nil {
		t.Fatal(err)
	}
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return unreadableGetStore{inner}, nil }
	t.Cleanup(func() { openStore = prev })
	stubProbe(t, product.KindClassicToken, nil)

	prevSave := saveConfigFile
	saveConfigFile = func(*config.File, string) error { return errors.New("another atl holds the lock") }
	t.Cleanup(func() { saveConfigFile = prevSave })

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "new-token\n",
		"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com", "--token-stdin"); err == nil {
		t.Fatal("the failed save must be reported")
	}

	// The rollback could not know what was there, so it must not delete.
	if _, err := inner.Get(key); err != nil {
		t.Fatalf("a credential the store could not be read back from was deleted by the rollback: %v", err)
	}
}

// TestAuthStatusJSONDistinguishesUnreadableFromAbsent is review round 3's
// N-5: on a degraded store the JSON used to say `"credential_stored":
// false` for every product, which is exactly what a genuine logout looks
// like, leaving English prose on stderr as the only signal. A program must
// be able to tell them apart from --json alone.
func TestAuthStatusJSONDistinguishesUnreadableFromAbsent(t *testing.T) {
	decode := func(t *testing.T, out string) authStatus {
		t.Helper()
		var got authStatus
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, out)
		}
		return got
	}

	// Case 1: the store is readable and genuinely holds nothing.
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	useFakeStore(t)
	root := testRoot(t, newAuthStatusCommand())
	out, _, err := runCommand(t, root, "", "status", "--json")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1", exitcode.From(err))
	}
	absent := decode(t, out)
	ps := absent.Contexts[0].Products[0]
	if ps.Stored == nil || *ps.Stored {
		t.Fatalf("a readable store with nothing in it must report credential_stored false, got %v", ps.Stored)
	}
	if !ps.StoreReadable {
		t.Fatal("store_readable must be true when the store opened")
	}
	if len(absent.Stores) != 1 || !absent.Stores[0].Readable {
		t.Fatalf("stores = %+v", absent.Stores)
	}

	// Case 2: the store could not be opened at all.
	writeConfig(t, twoContexts)
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return nil, store.ErrUnavailable }
	t.Cleanup(func() { openStore = prev })
	root = testRoot(t, newAuthStatusCommand())
	out, _, err = runCommand(t, root, "", "status", "--json")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1", exitcode.From(err))
	}
	unknown := decode(t, out)
	ps = unknown.Contexts[0].Products[0]
	if ps.Stored != nil {
		t.Fatalf("credential_stored must be absent when the store could not be read, got %v", *ps.Stored)
	}
	// Asserted on the raw JSON too, because a decoded nil pointer cannot
	// tell an omitted key from an explicit null — both are honest answers
	// ("unknown"), and both differ from the one answer that would be a
	// lie. What must never appear is a definite value.
	if strings.Contains(out, `"credential_stored":false`) || strings.Contains(out, `"credential_stored":true`) {
		t.Fatalf("an unreadable store must not report a definite credential_stored: %s", out)
	}
	if ps.StoreReadable {
		t.Fatal("store_readable must be false when the store did not open")
	}
	if len(unknown.Stores) != 1 || unknown.Stores[0].Readable || unknown.Stores[0].Error == "" {
		t.Fatalf("stores = %+v; the failure and its reason must be reported", unknown.Stores)
	}
	if !strings.Contains(out, `"stores"`) {
		t.Fatalf("the stores array must be present in the JSON: %s", out)
	}
}

// TestAuthStatusJSONNeverClaimsAKnownAnswerForAnUnreadableStore asserts on
// the raw output only, with no reference to the Go type. Its sibling above
// checks the decoded shape, but a decoded value cannot survive a change
// back to a plain bool — the test would stop compiling rather than fail,
// and a mutation that does not compile is not a mutation that was caught.
// This one keeps failing for the right reason under that change.
func TestAuthStatusJSONNeverClaimsAKnownAnswerForAnUnreadableStore(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return nil, store.ErrUnavailable }
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, newAuthStatusCommand())
	out, _, _ := runCommand(t, root, "", "status", "--json")
	if strings.Contains(out, `"credential_stored":false`) || strings.Contains(out, `"credential_stored":true`) {
		t.Fatalf("a store that could not be opened must not produce a definite credential_stored: %s", out)
	}
	if !strings.Contains(out, `"store_readable":false`) {
		t.Fatalf("the JSON must say the store was unreadable: %s", out)
	}
}

// TestLoginBitbucketOnlyContextIsNeverProbed is spec §4.3/§7 #39: with no
// site host there is nothing to classify and no tenant to look up, so a
// Bitbucket-only login must work with no network at all.
func TestLoginBitbucketOnlyContextIsNeverProbed(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	probes := stubProbe(t, product.KindClassicToken, nil)
	prevFetch := fetchCloudID
	fetchCloudID = func(context.Context, *http.Client, string) (string, error) {
		t.Error("a Bitbucket-only login must not look up a cloud id")
		return "", nil
	}
	t.Cleanup(func() { fetchCloudID = prevFetch })

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com", "--token-stdin"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if *probes != 0 {
		t.Fatalf("bitbucket was probed %d times, want 0", *probes)
	}
	pc := loadWrittenConfig(t).Contexts["bb"].Products["bitbucket"]
	if pc.CredentialKind != kindAPIToken {
		t.Fatalf("credential_kind = %q", pc.CredentialKind)
	}
	if pc.TokenBase != "" {
		t.Fatalf("token_base = %q, want empty: bitbucket has one base for both token kinds", pc.TokenBase)
	}
	if _, err := fake.Get(store.Key("bb", "bitbucket", store.KindRefresh)); err != nil {
		t.Fatalf("credential not stored: %v", err)
	}
}

// TestLoginWithoutValidityRecordsNoExpiry is spec §3.5: no answer means no
// recorded date and therefore never a warning. An invented expiry is worse
// than none.
func TestLoginWithoutValidityRecordsNoExpiry(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubProbe(t, product.KindClassicToken, nil)

	root := testRoot(t, NewLoginCommand())
	out, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com", "--token-stdin")
	if err != nil {
		t.Fatal(err)
	}
	if pc := loadWrittenConfig(t).Contexts["bb"].Products["bitbucket"]; pc.TokenExpiresAt != nil {
		t.Fatalf("token_expires_at = %v, want nil", pc.TokenExpiresAt)
	}
	if !strings.Contains(out, "No token validity recorded") {
		t.Fatalf("login must say that it cannot warn: %q", out)
	}
}

func TestLoginRejectsAnOutOfRangeValidity(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubProbe(t, product.KindClassicToken, nil)

	for _, days := range []string{"0", "-1", "366"} {
		root := testRoot(t, NewLoginCommand())
		_, _, err := runCommand(t, root, "s3cret-fixture-token\n",
			"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com",
			"--token-stdin", "--token-expires-in", days)
		if exitcode.From(err) != exitcode.Error {
			t.Fatalf("--token-expires-in %s: exit %d, want 1", days, exitcode.From(err))
		}
	}
}

// TestLoginRecordsTheSelfReportedExpiry pins the arithmetic: the recorded
// date is now plus the answered number of days, which is what the warning
// window is later measured against.
func TestLoginRecordsTheSelfReportedExpiry(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubProbe(t, product.KindClassicToken, nil)
	fixed := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	prev := timeNow
	timeNow = func() time.Time { return fixed }
	t.Cleanup(func() { timeNow = prev })

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com",
		"--token-stdin", "--token-expires-in", "30"); err != nil {
		t.Fatal(err)
	}
	got := loadWrittenConfig(t).Contexts["bb"].Products["bitbucket"].TokenExpiresAt
	if got == nil || !got.Equal(fixed.Add(30*24*time.Hour)) {
		t.Fatalf("token_expires_at = %v, want %v", got, fixed.Add(30*24*time.Hour))
	}
}

// TestLoginRenewReusesTheContext is §3.5: --renew takes site, email and
// the configured products from the context, so the only thing left to
// supply is the new token.
func TestLoginRenewReusesTheContext(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	probes := stubProbe(t, product.KindScopedToken, nil)
	prevFetch := fetchCloudID
	fetchCloudID = func(context.Context, *http.Client, string) (string, error) {
		t.Error("--renew must reuse the recorded cloud id, not look it up again")
		return "", nil
	}
	t.Cleanup(func() { fetchCloudID = prevFetch })

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "renewed-token\n", "login", "--renew", "--token-stdin"); err != nil {
		t.Fatalf("renew: %v", err)
	}
	// twoContexts' acme has jira and confluence, so both were probed and
	// both received the new token — the products come from the context.
	if *probes != 2 {
		t.Fatalf("probed %d times, want one per configured product", *probes)
	}
	for _, p := range []string{"jira", "confluence"} {
		got, err := fake.Get(store.Key("acme", p, store.KindRefresh))
		if err != nil || got != "renewed-token" {
			t.Fatalf("%s credential = %q, %v", p, got, err)
		}
	}
	cc := loadWrittenConfig(t).Contexts["acme"]
	if cc.Site != "acme.atlassian.net" || cc.Email != "me@example.com" || cc.CloudID != "cid-1" {
		t.Fatalf("--renew did not reuse the context: %+v", cc)
	}
}

// TestLoginRenewProductBitbucketOnAPITokenContextRenewsTheAPIToken is fix
// round 3's NEW-1 regression test and NEW-2's negative discriminator for
// auth.go's explicit-selection routing case
// (f.renew && oauthTargetsBitbucketOnly(f) && contextUsesBitbucketOAuth(...)).
//
// oauthTargetsBitbucketOnly is a flag-only predicate: it parses --product
// and never looks at the context's recorded credential_kind. Without the
// contextUsesBitbucketOAuth conjunct, --renew --product bitbucket on a
// context whose bitbucket product is a plain api-token — the documented
// default for Bitbucket (this file's own --oauth help text) — was forced
// into the Bitbucket *OAuth* route regardless, demanding a consumer client
// id the user never registered. --renew is supposed to take everything,
// including which kind of credential a product uses, from the context
// (spec §3.5): this test proves an api-token Bitbucket context can still
// be renewed the ordinary way with --product bitbucket named explicitly,
// which is exactly the combination the bug broke.
func TestLoginRenewProductBitbucketOnAPITokenContextRenewsTheAPIToken(t *testing.T) {
	writeConfig(t, `version: 1
current-context: bb
contexts:
  bb:
    email: me@example.com
    store: insecure
    products:
      bitbucket:
        credential_kind: api-token
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("bb", "bitbucket", store.KindRefresh), "old-token"); err != nil {
		t.Fatal(err)
	}

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "new-token\n", "login", "--context", "bb", "--renew", "--product", "bitbucket", "--token-stdin"); err != nil {
		t.Fatalf("--renew --product bitbucket on an api-token context: %v", err)
	}
	got, err := fake.Get(store.Key("bb", "bitbucket", store.KindRefresh))
	if err != nil || got != "new-token" {
		t.Fatalf("bitbucket credential = %q, %v; want the renewed api token — a route into Bitbucket OAuth would have failed on a missing --client-id instead", got, err)
	}
	pc := loadWrittenConfig(t).Contexts["bb"].Products["bitbucket"]
	if pc == nil || pc.CredentialKind != kindAPIToken {
		t.Fatalf("products.bitbucket.credential_kind = %+v, want %q: --renew must not silently switch the credential kind", pc, kindAPIToken)
	}
}

// TestLoginRenewProductBitbucketOnAMixed3LOAndAPITokenContextRenewsTheToken
// is fix round 4's NEW-1-residual regression test. Spec line 424 blesses a
// context that serves Jira over Atlassian 3LO and Bitbucket over a plain
// API token. On exactly that shape, `--renew --product bitbucket` used to
// hit `case f.renew && contextUsesOAuth(...)` — which fires on any context
// holding a 3LO product and never looked at --product — and be refused by
// oauthProducts ("Atlassian OAuth (3LO) does not authenticate against
// Bitbucket"). Loud, but it left that Bitbucket API token with no way to
// be renewed at all, against §3.5's "--renew übernimmt alles aus dem
// bestehenden Kontext". The routing now reads the named product's recorded
// credential_kind, so this lands on the ordinary API-token path.
func TestLoginRenewProductBitbucketOnAMixed3LOAndAPITokenContextRenewsTheToken(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        token_base: site
        oauth:
          client_id: client-1
      bitbucket:
        credential_kind: api-token
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "bitbucket", store.KindRefresh), "old-token"); err != nil {
		t.Fatal(err)
	}
	// Bitbucket is never probed (spec §4.3), so a probe here would mean
	// the run went somewhere it had no business going.
	stubProbe(t, product.KindClassicToken, errors.New("nothing may probe on a bitbucket-only renew"))

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "new-token\n", "login", "--renew", "--product", "bitbucket", "--token-stdin"); err != nil {
		t.Fatalf("--renew --product bitbucket on a 3LO+api-token context: %v", err)
	}
	if got, err := fake.Get(store.Key("acme", "bitbucket", store.KindRefresh)); err != nil || got != "new-token" {
		t.Fatalf("bitbucket credential = %q, %v; want the renewed api token", got, err)
	}
	cc := loadWrittenConfig(t).Contexts["acme"]
	if pc := cc.Products["bitbucket"]; pc == nil || pc.CredentialKind != kindAPIToken {
		t.Fatalf("products.bitbucket.credential_kind = %+v, want %q", pc, kindAPIToken)
	}
	// The Jira 3LO grant is not what was asked for and must be untouched.
	if pc := cc.Products["jira"]; pc == nil || pc.CredentialKind != kindAtlassianOAuth {
		t.Fatalf("products.jira.credential_kind = %+v, want %q: a bitbucket renew must not rewrite the 3LO product", pc, kindAtlassianOAuth)
	}
}

// TestLoginRenewRejectsAProductNameItCannotParse is fix round 5's NEW-1
// regression test. renewSelectionKind's `ps, err := parseProducts(...)`
// had no test at all: mutating it to discard the error left the suite
// green while the mutant *panicked* on kinds[0] for this input. Before
// round 4 the same input was worse than a panic — oauthTargetsBitbucketOnly
// swallowed the parse error, so `--renew --product jiraa` on a
// Bitbucket-OAuth context renewed Bitbucket and exited 0 with the typo
// silently discarded.
func TestLoginRenewRejectsAProductNameItCannotParse(t *testing.T) {
	for _, name := range []string{"jiraa", "", "JIRA "} {
		t.Run(name, func(t *testing.T) {
			writeConfig(t, `version: 1
current-context: bb
contexts:
  bb:
    bitbucket_workspace: ws
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
			t.Setenv("ATL_CONTEXT", "")
			t.Setenv("ATL_STORE", "")
			fake := useFakeStore(t)
			bbKey := store.OAuthKey("bb", store.Fingerprint("bb-client-1"), store.KindRefresh)
			if err := fake.Set(bbKey, "bb-refresh-0"); err != nil {
				t.Fatal(err)
			}
			noProbe(t)

			_, _, err := runCommand(t, testRoot(t, NewLoginCommand()), "", "login", "--renew", "--context", "bb", "--product", name)
			if err == nil {
				t.Fatal("a product name atl cannot parse must not be silently discarded")
			}
			if code := exitcode.From(err); code != exitcode.Error {
				t.Fatalf("exit %d, want 1", code)
			}
			if !strings.Contains(err.Error(), name) {
				t.Fatalf("the error must quote what it could not parse (%q), got %q", name, err.Error())
			}
			if got, _ := fake.Get(bbKey); got != "bb-refresh-0" {
				t.Fatalf("the Bitbucket grant rotated to %q on a run that never named a valid product", got)
			}
		})
	}
}

// TestLoginRenewTreatsAnUnrecordedCredentialKindAsAnAPIToken is fix round
// 5's NEW-2 discriminator. renewSelectionKind normalises an empty
// credential_kind to api-token, the same reading allAPIToken makes;
// deleting that normalisation left the suite green. It is load-bearing:
// a product section written by hand, or by an older atl, can carry no
// credential_kind at all, and without the normalisation this context
// reports two kinds — the spurious "different credential kinds ( and
// api-token)" — for two products that are both plain API tokens.
func TestLoginRenewTreatsAnUnrecordedCredentialKindAsAnAPIToken(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        token_base: site
      bitbucket:
        credential_kind: api-token
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	stubProbe(t, product.KindClassicToken, nil)

	_, _, err := runCommand(t, testRoot(t, NewLoginCommand()), "new-token\n",
		"login", "--renew", "--context", "acme", "--product", "jira", "--product", "bitbucket", "--token-stdin")
	if err != nil {
		t.Fatalf("a product with no recorded credential_kind is an API token, not a third kind: %v", err)
	}
	for _, p := range []string{"jira", "bitbucket"} {
		if got, err := fake.Get(store.Key("acme", p, store.KindRefresh)); err != nil || got != "new-token" {
			t.Fatalf("%s credential = %q, %v; both products are API tokens and both must be renewed", p, got, err)
		}
	}
}

// TestLoginRenewRefusesAHandWrittenImpossibleCredentialKind is NEW-3's
// second half: `atl config set` now refuses to pair bitbucket-oauth with
// jira, but the config file is meant to be editable by hand (spec §4.2),
// and the routing is where a recorded kind becomes a provider. Without the
// check there, this config sends the piped Atlassian client secret to
// bitbucket.org as HTTP Basic auth — round 2's cross-provider disclosure.
// The Bitbucket token endpoint points at a closed port, so a reappearing
// bug fails loudly here rather than reaching the real bitbucket.org.
func TestLoginRenewRefusesAHandWrittenImpossibleCredentialKind(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: client-1
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	noProbe(t)
	oldBBURL := bitbucketOAuthTokenURL
	bitbucketOAuthTokenURL = "http://127.0.0.1:1/token"
	t.Cleanup(func() { bitbucketOAuthTokenURL = oldBBURL })

	_, _, err := runCommand(t, testRoot(t, NewLoginCommand()), "s3cr3t-fixture\n",
		"login", "--renew", "--context", "acme", "--product", "jira", "--client-secret-stdin")
	if err == nil {
		t.Fatal("a credential kind that cannot authenticate the named product must be refused, not routed")
	}
	if !strings.Contains(err.Error(), kindBitbucketOAuth) || !strings.Contains(err.Error(), "jira") {
		t.Fatalf("the error must name the impossible pairing it found, got %q", err.Error())
	}
}

// TestLoginNeverAcceptsATokenAsAnArgument pins §4.7 at the flag level: no
// flag exists that would put a secret in argv, where /proc/<pid>/cmdline
// makes it readable by any process of the same user.
func TestLoginNeverAcceptsATokenAsAnArgument(t *testing.T) {
	flags := NewLoginCommand().Flags()
	for _, name := range []string{"token", "with-token", "password", "secret", "passphrase"} {
		if flags.Lookup(name) != nil {
			t.Errorf("atl login must not have a --%s flag: secrets never go in argv (spec §4.7)", name)
		}
	}
	if flags.Lookup("token-stdin") == nil {
		t.Error("atl login needs --token-stdin, the documented non-interactive path")
	}
	if flags.Lookup("hostname") != nil {
		t.Error("there is deliberately no --hostname (spec §3.2, §4.2)")
	}
}

// TestNoAuthTokenCommand is spec §4.7 and §7 P2: `atl auth token` must not
// exist, in any spelling cobra would accept.
func TestNoAuthTokenCommand(t *testing.T) {
	for _, c := range NewAuthCommand().Commands() {
		if c.Name() == "token" {
			t.Fatal("atl auth token exists; it must not (spec §4.7)")
		}
		for _, alias := range c.Aliases {
			if alias == "token" {
				t.Fatalf("%s aliases token; atl must never print a credential", c.Name())
			}
		}
	}
}

// TestNoHostnameFlagAnywhere pins the other deliberate omission: site and
// credential must come from one source, the context (spec §4.2).
func TestNoHostnameFlagAnywhere(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if f := c.Flags().Lookup("hostname"); f != nil {
			t.Errorf("%s has a --hostname flag", c.CommandPath())
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	for _, c := range []*cobra.Command{NewAuthCommand(), NewContextCommand(), NewConfigCommand(), NewAPICommand()} {
		walk(c)
	}
}

func TestWarnTokenExpiry(t *testing.T) {
	now := time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC)
	at := func(days int) *config.Product {
		t := now.Add(time.Duration(days) * 24 * time.Hour)
		return &config.Product{TokenExpiresAt: &t}
	}
	cases := []struct {
		name string
		pc   *config.Product
		want string
	}{
		{"no recorded validity is silent", &config.Product{}, ""},
		{"outside the window is silent", at(15), ""},
		{"inside the window warns", at(13), "expires in 13 days"},
		{"on the boundary warns", at(14), "expires in 14 days"},
		{"already expired says so", at(-3), "expired on 2026-08-06"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			warnTokenExpiry(&buf, "acme", product.Jira, tc.pc, now)
			if tc.want == "" {
				if buf.Len() != 0 {
					t.Fatalf("want silence, got %q", buf.String())
				}
				return
			}
			if !strings.Contains(buf.String(), tc.want) {
				t.Fatalf("want %q in %q", tc.want, buf.String())
			}
		})
	}
}

const expiringConfig = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
        token_expires_at: 2026-08-15T00:00:00Z
`

// TestResolveTargetWarnsBeforeAnApiTokenExpires proves the warning is
// actually wired into the path every credential-using command takes, not
// merely implemented. Deleting the warnTokenExpiry call in resolveTarget
// must fail this test.
func TestResolveTargetWarnsBeforeAnApiTokenExpires(t *testing.T) {
	writeConfig(t, expiringConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	noProbe(t)
	prev := timeNow
	timeNow = func() time.Time { return time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { timeNow = prev })

	cmd := flagCmd(t, "")
	var errBuf bytes.Buffer
	cmd.SetErr(&errBuf)
	if _, err := resolveTarget(cmd, product.Jira); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errBuf.String(), "expires in 6 days") {
		t.Fatalf("stderr = %q, want the expiry warning", errBuf.String())
	}
}

// TestExpiryWarningAdvisesACommandThatRenewsTheRightProduct is fix round
// 5's NEW-6 regression test, and it applies round 4's technique: the
// command the warning prints is extracted from stderr and **run**, not
// compared as text.
//
// The shape is the one that broke: `jira: api-token` (expiring, so the
// warning fires) plus `bitbucket: bitbucket-oauth`. A bare
// `atl login --renew` on it takes the Bitbucket OAuth route — nothing in
// the context makes it prefer Jira — so a warning about an expiring *Jira*
// API token used to advise a command that launches a *Bitbucket* browser
// flow and dies on a missing --client-id. warnTokenExpiry knows the
// context and the product; the command now names both.
func TestExpiryWarningAdvisesACommandThatRenewsTheRightProduct(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
        token_expires_at: 2026-08-15T00:00:00Z
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "jira", store.KindRefresh), "old-token"); err != nil {
		t.Fatal(err)
	}
	bbKey := store.OAuthKey("acme", store.Fingerprint("bb-client-1"), store.KindRefresh)
	if err := fake.Set(bbKey, "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	prev := timeNow
	timeNow = func() time.Time { return time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { timeNow = prev })
	stubProbe(t, product.KindClassicToken, nil)

	// `atl auth status` is one of the callers of warnTokenExpiry; the other
	// is resolveTarget, on every credential-using command.
	_, stderr, _ := runCommand(t, testRoot(t, newAuthStatusCommand()), "", "status")
	if !strings.Contains(stderr, "expires in 6 days") {
		t.Fatalf("stderr = %q, want the expiry warning", stderr)
	}
	var advised string
	for _, c := range backtickedCommands(stderr) {
		if strings.HasPrefix(c, "atl login") {
			advised = c
		}
	}
	if advised == "" {
		t.Fatalf("the warning must name a way out, got %q", stderr)
	}

	// Run it. The only addition is --token-stdin: a terminal would prompt
	// for the token, and a test has no terminal (§4.7 forbids passing it in
	// argv either way).
	args := strings.Fields(advised)
	if args[0] != "atl" {
		t.Fatalf("advice %q does not start with atl", advised)
	}
	args = append(args[1:], "--token-stdin")
	if _, _, err := runCommand(t, testRoot(t, NewLoginCommand()), "new-token\n", args...); err != nil {
		t.Fatalf("the advised command %q does not renew the token it warned about: %v", advised, err)
	}
	if got, err := fake.Get(store.Key("acme", "jira", store.KindRefresh)); err != nil || got != "new-token" {
		t.Fatalf("jira credential = %q, %v; the advice must renew the product it warned about", got, err)
	}
	if got, _ := fake.Get(bbKey); got != "bb-refresh-0" {
		t.Fatalf("the Bitbucket grant was touched (%q): a Jira token warning must not steer at Bitbucket", got)
	}
}

// TestWhoamiRejectionAdvisesTheContextAndProductItIsAbout pins the same
// class at runWhoami's 401/403 (fix round 5, NEW-6): the message already
// names the context and the product, so the command it prints has to name
// them too — a bare `atl login --renew` renews whatever the *current*
// context's provider order picks, which on the shape above is a different
// provider entirely. The command's form is executed for real in
// TestExpiryWarningAdvisesACommandThatRenewsTheRightProduct; both call
// renewCommand.
func TestWhoamiRejectionAdvisesTheContextAndProductItIsAbout(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	resolve := func(cmd *cobra.Command, p product.Product) (*apiTarget, error) {
		return &apiTarget{Client: srv.Client(), BaseURL: srv.URL, Auth: auth.NewAPIToken("me@example.com", "tok"), Site: "acme.atlassian.net"}, nil
	}
	_, _, err := runCommand(t, testRoot(t, newWhoamiCommand(resolve)), "", "whoami")
	if err == nil {
		t.Fatal("a rejected credential must fail")
	}
	if !strings.Contains(err.Error(), renewCommand("acme", product.Jira)) {
		t.Fatalf("the way back must name the context and product it just reported on, got %q", err.Error())
	}
}

// TestResolveTargetInventsNoExpiryWarning is the same wiring seen from the
// other side: the same context without a recorded validity is silent.
func TestResolveTargetInventsNoExpiryWarning(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	noProbe(t)

	cmd := flagCmd(t, "")
	var errBuf bytes.Buffer
	cmd.SetErr(&errBuf)
	if _, err := resolveTarget(cmd, product.Jira); err != nil {
		t.Fatal(err)
	}
	if errBuf.Len() != 0 {
		t.Fatalf("stderr = %q, want silence: no recorded validity means no warning", errBuf.String())
	}
}

// TestResolveTargetEnvSiteContradictsASitelessContext covers the arm the
// original condition skipped: with `ctx.Site != ""` in the guard, a
// Bitbucket-only context silently accepted any ATL_SITE at all, which is
// exactly the "credential binds to the resolved context and its site" rule
// (§4.2) not being enforced.
func TestResolveTargetEnvSiteContradictsASitelessContext(t *testing.T) {
	writeConfig(t, `version: 1
current-context: bb
contexts:
  bb:
    email: me@example.com
    products:
      bitbucket:
        credential_kind: api-token
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	t.Setenv("ATL_SITE", "acme.atlassian.net")
	noProbe(t)
	_, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: %v", exitcode.From(err), err)
	}
}

// TestEnvSiteRuleIsTheSameForFlagAndEnvContext is §7 P1 #21: the binding
// rule must not depend on how the context was named. The earlier draft's
// --context-only rule was bypassable through ATL_CONTEXT.
func TestEnvSiteRuleIsTheSameForFlagAndEnvContext(t *testing.T) {
	t.Setenv("ATL_TOKEN", "tok-fixture")
	t.Setenv("ATL_SITE", "somewhere-else.atlassian.net")

	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	noProbe(t)
	if _, err := resolveTarget(flagCmd(t, "other"), product.Jira); exitcode.From(err) != exitcode.Error {
		t.Fatalf("--context: exit %d, want 1", exitcode.From(err))
	}

	t.Setenv("ATL_CONTEXT", "other")
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); exitcode.From(err) != exitcode.Error {
		t.Fatalf("ATL_CONTEXT: exit %d, want 1", exitcode.From(err))
	}
}

// TestLogoutRemovesRefreshAccessAndClientSecret is §7 P1 #35. The access
// token is the entry that matters: §4.4 reuses it until it expires, so
// leaving it behind would keep the user signed in for up to two hours
// after logging out.
func TestLogoutRemovesRefreshAccessAndClientSecret(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	seed(t, fake, "acme", "confluence")
	seed(t, fake, "other", "jira")

	root := testRoot(t, NewLogoutCommand())
	if _, _, err := runCommand(t, root, "", "logout", "--context", "acme"); err != nil {
		t.Fatal(err)
	}
	if keys, _ := fake.List("atl:acme:"); len(keys) != 0 {
		t.Fatalf("logout left %v behind", keys)
	}
	if keys, _ := fake.List("atl:other:"); len(keys) != 3 {
		t.Fatalf("logout touched another context: %v", keys)
	}
	// The context line survives so --renew keeps working (§7 P1 #63).
	if _, ok := loadWrittenConfig(t).Contexts["acme"]; !ok {
		t.Fatal("logout without --purge must keep the context line")
	}
}

func TestLogoutPurgeRemovesTheContextLine(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")

	root := testRoot(t, NewLogoutCommand())
	if _, _, err := runCommand(t, root, "", "logout", "--context", "acme", "--purge"); err != nil {
		t.Fatal(err)
	}
	cfg := loadWrittenConfig(t)
	if _, ok := cfg.Contexts["acme"]; ok {
		t.Fatal("--purge must remove the context line")
	}
	if cfg.CurrentContext == "acme" {
		t.Fatal("--purge must not leave current-context pointing at a context that is gone")
	}
	if _, ok := cfg.Contexts["other"]; !ok {
		t.Fatal("--purge removed the wrong context")
	}
}

// TestLogoutSaysItDidNotRevokeAnything is §4.4b's explicit non-goal: the
// grant lives on until it is revoked in the web UI, and the message has to
// say so with the URL rather than let the user believe otherwise.
func TestLogoutSaysItDidNotRevokeAnything(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	useFakeStore(t)

	root := testRoot(t, NewLogoutCommand())
	out, _, err := runCommand(t, root, "", "logout", "--context", "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"did not revoke", apiTokenRevokeURL, grantRevokeURL, bitbucketRevokeURL} {
		if !strings.Contains(out, want) {
			t.Errorf("logout output must contain %q:\n%s", want, out)
		}
	}
}

// TestAuthStatusReportsOrphans is §4.4b: entries whose context was removed
// from the YAML by hand are unreachable but still present, and status is
// where a user finds out.
func TestAuthStatusReportsOrphans(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	seed(t, fake, "ghost", "jira")

	root := testRoot(t, newAuthStatusCommand())
	out, errOut, err := runCommand(t, root, "", "status")
	if err != nil {
		t.Fatal(err)
	}
	var got authStatus
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("status output is not JSON: %v\n%s", err, out)
	}
	if len(got.Orphans) != 3 {
		t.Fatalf("orphans = %v, want the three ghost entries", got.Orphans)
	}
	for _, k := range got.Orphans {
		if !strings.HasPrefix(k, "atl:ghost:") {
			t.Fatalf("%q is not an orphan: its context exists", k)
		}
	}
	if !strings.Contains(errOut, "atl context delete --orphans") {
		t.Fatalf("status must name the cleanup command: %q", errOut)
	}
}

// TestAuthStatusWorksWithoutAStore is §4.4b: status must still produce its
// report on a machine with no usable keyring rather than refuse to run —
// and it must say that it could not *look*, not that nobody is logged in
// (review round 2, N-3). Reporting a degraded store as "run atl login" is
// the same false logout the recorded `store` field exists to prevent, just
// moved from the flag to the verdict.
func TestAuthStatusWorksWithoutAStore(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return nil, store.ErrUnavailable }
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, newAuthStatusCommand())
	out, errOut, err := runCommand(t, root, "", "status")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: %v", exitcode.From(err), err)
	}
	if !strings.Contains(err.Error(), "could not read") {
		t.Fatalf("the verdict must distinguish an unreadable store from an absent credential: %v", err)
	}
	if strings.Contains(err.Error(), "run atl login") {
		t.Fatalf("an unreadable store must not be reported as being logged out: %v", err)
	}
	if !strings.Contains(errOut, "cannot read the") {
		t.Fatalf("status must name the store it could not open: %q", errOut)
	}
	if !strings.Contains(out, `"name":"acme"`) {
		t.Fatalf("the report must still be written: %q", out)
	}
}

// TestAuthStatusScansOnlyTheStoresTheConfigNames: status reports on
// configured contexts, so opening a store no context refers to would only
// produce a warning about a keyring nobody asked for.
func TestAuthStatusScansOnlyTheStoresTheConfigNames(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	opened := 0
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) {
		opened++
		return nil, store.ErrUnavailable
	}
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, newAuthStatusCommand())
	_, errOut, err := runCommand(t, root, "", "status")
	if opened != 0 {
		t.Fatalf("status opened %d stores on an empty config, want none", opened)
	}
	if errOut != "" {
		t.Fatalf("status must not warn about a store no context refers to: %q", errOut)
	}
	if !strings.Contains(err.Error(), "run atl login") {
		t.Fatalf("with no contexts and nothing unreadable, the verdict is a plain logged-out: %v", err)
	}
}

// TestAuthStatusExitsOneWhenNobodyIsLoggedIn and its sibling below are the
// C-2 ruling: gh exits 1 when not logged in, and scripts are trained on
// that, so `if atl auth status; then …` has to mean "there is a usable
// credential". The report is still written in both cases.
func TestAuthStatusExitsOneWhenNobodyIsLoggedIn(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	useFakeStore(t) // empty: contexts exist, credentials do not

	root := testRoot(t, newAuthStatusCommand())
	out, _, err := runCommand(t, root, "", "status")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: %v", exitcode.From(err), err)
	}
	if !strings.Contains(out, `"name":"acme"`) {
		t.Fatalf("the report must still be written: %q", out)
	}
}

func TestAuthStatusExitsZeroWithAStoredCredential(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")

	root := testRoot(t, newAuthStatusCommand())
	if _, _, err := runCommand(t, root, "", "status"); err != nil {
		t.Fatalf("one stored credential must be enough for exit 0: %v", err)
	}
}

// TestAuthStatusNamesAnUnreadablePassphraseFile is review round 1's I-2:
// swallowing the selection error made `atl auth status --passphrase-file
// /does/not/exist` fall back to the keyring and report "no credential
// stored" — the reading "you are logged out" for a file that is merely
// misspelt, which is the exact confusion the recorded store field exists
// to prevent.
func TestAuthStatusNamesAnUnreadablePassphraseFile(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	useFakeStore(t)

	root := testRoot(t, newAuthStatusCommand())
	_, errOut, _ := runCommand(t, root, "", "status", "--store", "file", "--passphrase-file", "/does/not/exist")
	if !strings.Contains(errOut, "passphrase-file") {
		t.Fatalf("stderr must name the unreadable file: %q", errOut)
	}
}

// TestAuthRefreshDropsCachedAccessTokens: the cached access token is the
// only thing an API-token context has to drop, and dropping it is what
// makes the next call re-derive rather than reuse.
func TestAuthRefreshDropsCachedAccessTokens(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")

	root := testRoot(t, newAuthRefreshCommand())
	out, _, err := runCommand(t, root, "", "refresh", "--context", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fake.Get(store.Key("acme", "jira", store.KindAccess)); err == nil {
		t.Fatal("refresh must drop the cached access token")
	}
	if _, err := fake.Get(store.Key("acme", "jira", store.KindRefresh)); err != nil {
		t.Fatal("refresh must not drop the refresh token")
	}
	if !strings.Contains(out, "not rotated") {
		t.Fatalf("refresh must be honest about API tokens: %q", out)
	}
}

func TestWhoamiReportsAccountAndContext(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accountId":"5b10a","displayName":"Ada","emailAddress":"me@example.com"}`))
	}))
	defer srv.Close()

	resolve := func(*cobra.Command, product.Product) (*apiTarget, error) {
		return &apiTarget{
			ContextName: "acme",
			Site:        "acme.atlassian.net",
			BaseURL:     srv.URL,
			Client:      srv.Client(),
			Auth:        auth.NewAPIToken("me@example.com", "tok"),
		}, nil
	}
	root := testRoot(t, newWhoamiCommand(resolve))
	out, _, err := runCommand(t, root, "", "whoami")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/rest/api/3/myself" {
		t.Fatalf("whoami asked %q", gotPath)
	}
	var info whoamiInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatalf("whoami output is not JSON: %v\n%s", err, out)
	}
	if info.Context != "acme" || info.AccountID != "5b10a" || info.DisplayName != "Ada" {
		t.Fatalf("whoami = %+v", info)
	}
}

func TestWhoamiRejectedCredentialIsExit4(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	resolve := func(*cobra.Command, product.Product) (*apiTarget, error) {
		return &apiTarget{ContextName: "acme", BaseURL: srv.URL, Client: srv.Client(), Auth: auth.NewAPIToken("me@example.com", "tok")}, nil
	}
	root := testRoot(t, newWhoamiCommand(resolve))
	_, _, err := runCommand(t, root, "", "whoami")
	if exitcode.From(err) != exitcode.Auth {
		t.Fatalf("exit %d, want 4: %v", exitcode.From(err), err)
	}
}

func TestDeriveContextNameFromSiteHost(t *testing.T) {
	cases := map[string]string{
		"acme.atlassian.net": "acme",
		"go.jira.acme.com":   "go",
		"acme":               "acme",
	}
	for site, want := range cases {
		if got := deriveContextName(site); got != want {
			t.Errorf("deriveContextName(%q) = %q, want %q", site, got, want)
		}
	}
	if got := deriveContextName("a.b.c"); !config.ValidContextName(got) {
		t.Errorf("derived name %q is not a valid keyring key component", got)
	}
}

// storeFlagCmd builds a command carrying the global store flags, with the
// named ones set — the shape storeSelection actually reads them from now
// that they live on the root (review round 1, C-3).
func storeFlagCmd(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	c := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
	RegisterStoreFlags(c.Flags())
	c.SetArgs(args)
	c.SetOut(new(bytes.Buffer))
	c.SetErr(new(bytes.Buffer))
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStoreSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("ATL_STORE", "")
	t.Setenv("ATL_STORE_FILE", "")
	t.Setenv("ATL_STORE_PASSPHRASE", "")

	// --insecure-storage is the documented shorthand, and contradicting it
	// with --store is a usage error rather than a silent winner.
	if _, err := storeSelection(storeFlagCmd(t, "--store", "file", "--insecure-storage"), ""); err == nil {
		t.Error("--insecure-storage plus --store file must be refused")
	}
	sel, err := storeSelection(storeFlagCmd(t, "--insecure-storage"), "")
	if err != nil || sel.Mode != "insecure" {
		t.Fatalf("sel = %+v, err = %v", sel, err)
	}
	if sel.Path != filepath.Join(dir, "atl", "credentials.json") {
		t.Fatalf("insecure store path = %q", sel.Path)
	}

	// The passphrase comes from a file or the environment, never argv.
	pf := filepath.Join(dir, "pass")
	if err := os.WriteFile(pf, []byte("hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sel, err = storeSelection(storeFlagCmd(t, "--store", "file", "--passphrase-file", pf), "")
	if err != nil {
		t.Fatal(err)
	}
	if string(sel.Passphrase) != "hunter2" {
		t.Fatalf("passphrase = %q, want the file's contents without its trailing newline", sel.Passphrase)
	}

	t.Setenv("ATL_STORE_PASSPHRASE", "from-env")
	sel, err = storeSelection(storeFlagCmd(t, "--store", "file"), "")
	if err != nil || string(sel.Passphrase) != "from-env" {
		t.Fatalf("sel = %+v, err = %v", sel, err)
	}

	// An unreadable --passphrase-file is reported, never silently ignored:
	// falling back would read as "no credential stored", i.e. as being
	// logged out (review round 1, I-2).
	if _, err := storeSelection(storeFlagCmd(t, "--store", "file", "--passphrase-file", filepath.Join(dir, "nope")), ""); err == nil {
		t.Error("an unreadable --passphrase-file must be reported")
	}

	// A mode nothing understands fails where it is written, rather than
	// surfacing later as an opaque store error.
	if _, err := storeSelection(storeFlagCmd(t), "keyrig"); err == nil {
		t.Error("an unknown store mode must be refused")
	}
}

// TestStoreSelectionPrecedence is the C-1 ruling: the context's recorded
// store is the default, and flag and environment override it. Without the
// default, every command after `atl login --store file` would need
// ATL_STORE set forever, and forgetting it looks exactly like being
// logged out.
func TestStoreSelectionPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("ATL_STORE_FILE", "")
	t.Setenv("ATL_STORE_PASSPHRASE", "x")

	t.Setenv("ATL_STORE", "")
	sel, err := storeSelection(storeFlagCmd(t), "file")
	if err != nil || sel.Mode != "file" {
		t.Fatalf("the context's store must be the default: %+v %v", sel, err)
	}
	if sel.Path != filepath.Join(dir, "atl", "credentials.enc") {
		t.Fatalf("file store path = %q", sel.Path)
	}

	t.Setenv("ATL_STORE", "insecure")
	if sel, _ := storeSelection(storeFlagCmd(t), "file"); sel.Mode != "insecure" {
		t.Fatalf("ATL_STORE must beat the context's store, got %q", sel.Mode)
	}
	if sel, _ := storeSelection(storeFlagCmd(t, "--store", "keyring"), "file"); sel.Mode != "keyring" {
		t.Fatalf("--store must beat ATL_STORE and the context, got %q", sel.Mode)
	}
}

// TestLoginRecordsTheStoreItUsed and its read-path half: the whole point
// of the recorded field is that nothing afterwards has to repeat the
// choice.
func TestLoginRecordsTheStoreItUsed(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	t.Setenv("ATL_TOKEN", "")
	fake := useFakeStore(t)
	stubProbe(t, product.KindClassicToken, nil)

	root := testRoot(t, NewLoginCommand())
	if _, _, err := runCommand(t, root, "s3cret-fixture-token\n",
		"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com",
		"--token-stdin", "--insecure-storage"); err != nil {
		t.Fatal(err)
	}
	if got := loadWrittenConfig(t).Contexts["bb"].Store; got != "insecure" {
		t.Fatalf("recorded store = %q, want insecure", got)
	}

	// The read path must now find the credential with no flag and no
	// environment variable at all: the selection comes from the context.
	var seen store.Selection
	prev := openStore
	openStore = func(sel store.Selection) (store.Store, error) {
		seen = sel
		return fake, nil
	}
	t.Cleanup(func() { openStore = prev })
	if _, err := resolveTarget(flagCmd(t, "bb"), product.Bitbucket); err != nil {
		t.Fatal(err)
	}
	if seen.Mode != "insecure" {
		t.Fatalf("the read path opened the %q store; it must follow the context's recorded choice", seen.Mode)
	}
}

// seed writes all three entries for one context/product pair.
func seed(t *testing.T, st store.Store, ctx, prod string) {
	t.Helper()
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if err := st.Set(store.Key(ctx, prod, k), string(k)+"-value"); err != nil {
			t.Fatal(err)
		}
	}
}

// failingAuth is an Authenticator whose Apply fails with an already
// classified error, the way a broken credential_exec, a rejected refresh
// grant or an expired API token does. It exists so a test can ask what
// exit code a command derives from an authentication failure that never
// reaches the network.
type failingAuth struct{ err error }

func (f failingAuth) Kind() string { return kindAPIToken }
func (f failingAuth) Apply(*http.Request) error {
	return f.err
}

// TestWhoamiKeepsTheExitCodeOfAFailingAuthenticator pins final review X-1.
// runWhoami used to wrap Auth.Apply's error in exitcode.NewError, and
// exitcode.From matches the *outer* *exitcode.Err first, so every
// authentication failure that never reached the server came out of
// `atl whoami` as exit 1 while `atl api` and the convenience commands
// answered 4 on the identical failure. That breaks spec §3.4's own script
// idiom (`if [ $? -eq 4 ]; then atl login; fi`) on the very command a
// script uses to check whether it is authenticated.
//
// The assertion is a comparison against `atl api`, not a hard-coded 4:
// what the finding is about is the two commands disagreeing, so the test
// fails if either side drifts.
func TestWhoamiKeepsTheExitCodeOfAFailingAuthenticator(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accountId":"5b10a"}`))
	}))
	defer srv.Close()

	applyErr := exitcode.NewAuth(errors.New("credential_exec command failed: exit status 7"))
	resolve := func(*cobra.Command, product.Product) (*apiTarget, error) {
		return &apiTarget{
			ContextName: "acme",
			BaseURL:     srv.URL,
			Client:      srv.Client(),
			Auth:        failingAuth{err: applyErr},
		}, nil
	}

	_, _, whoamiErr := runCommand(t, testRoot(t, newWhoamiCommand(resolve)), "", "whoami")
	_, _, apiErr := runCommand(t, testRoot(t, newAPICommand(resolve)), "", "api", "jira", "/rest/api/3/myself")

	if got, want := exitcode.From(whoamiErr), exitcode.From(apiErr); got != want {
		t.Fatalf("atl whoami exits %d on the same failing credential atl api exits %d on: §3.4's `if [ $? -eq 4 ]` idiom has to mean the same thing on both (%v)", got, want, whoamiErr)
	}
	if got := exitcode.From(whoamiErr); got != exitcode.Auth {
		t.Fatalf("an authentication failure is exit 4, got %d: %v", got, whoamiErr)
	}
}
