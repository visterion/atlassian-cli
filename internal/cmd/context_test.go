package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// TestContextRenameRekeysKeyringEntries is §7 P1 #54. The context name is
// part of every keyring key (§4.4), so a rename that only rewrote the
// config line would be a silent logout leaving three unreachable secrets
// per product behind.
func TestContextRenameRekeysKeyringEntries(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	seed(t, fake, "acme", "confluence")
	seed(t, fake, "other", "jira")

	root := testRoot(t, NewContextCommand())
	if _, _, err := runCommand(t, root, "", "context", "rename", "acme", "prod"); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{"jira", "confluence"} {
		for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
			got, err := fake.Get(store.Key("prod", p, k))
			if err != nil {
				t.Fatalf("%s/%s is unreachable under the new name: %v", p, k, err)
			}
			if got != string(k)+"-value" {
				t.Fatalf("%s/%s = %q: the value did not survive the rename", p, k, got)
			}
		}
	}
	if left, _ := fake.List("atl:acme:"); len(left) != 0 {
		t.Fatalf("the old keys survived the rename: %v", left)
	}
	if left, _ := fake.List("atl:other:"); len(left) != 3 {
		t.Fatalf("the rename touched another context: %v", left)
	}

	cfg := loadWrittenConfig(t)
	if _, ok := cfg.Contexts["prod"]; !ok {
		t.Fatal("the config line did not follow the rename")
	}
	if _, ok := cfg.Contexts["acme"]; ok {
		t.Fatal("the old config line survived the rename")
	}
	if cfg.CurrentContext != "prod" {
		t.Fatalf("current-context = %q, want the new name", cfg.CurrentContext)
	}
}

// failingStore fails Set for one specific key. It exists to drive the
// half-copied rename: the interesting question is not whether the happy
// path works but whether a failure halfway leaves the old name as the
// single complete truth.
type failingStore struct {
	store.Store
	failOn string
}

func (f *failingStore) Set(k, v string) error {
	if k == f.failOn {
		return errors.New("backend refused the write")
	}
	return f.Store.Set(k, v)
}

func TestContextRenameFailureLeavesTheOldNameIntact(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	inner := store.NewFake()
	seed(t, inner, "acme", "jira")
	seed(t, inner, "acme", "confluence")
	// Fail on the *last* key the rename touches, so five copies are
	// already in place when it does: a failure on the first key would
	// leave nothing to roll back and the assertion below would hold even
	// with rollbackCopies deleted (found by mutation).
	failing := &failingStore{Store: inner, failOn: store.Key("prod", "jira", store.KindRefresh)}
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return failing, nil }
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, NewContextCommand())
	_, _, err := runCommand(t, root, "", "context", "rename", "acme", "prod")
	if err == nil {
		t.Fatal("a rename whose copy fails must not report success")
	}

	if left, _ := inner.List("atl:prod:"); len(left) != 0 {
		t.Fatalf("a failed rename left copies behind: %v", left)
	}
	if left, _ := inner.List("atl:acme:"); len(left) != 6 {
		t.Fatalf("a failed rename damaged the original entries: %v", left)
	}
	cfg := loadWrittenConfig(t)
	if _, ok := cfg.Contexts["acme"]; !ok {
		t.Fatal("a failed rename must leave the config untouched")
	}
	if _, ok := cfg.Contexts["prod"]; ok {
		t.Fatal("a failed rename must not create the new config line")
	}
}

// lyingStore accepts writes and then hands back something else. It stands
// in for a backend that silently truncates or drops a value — the case the
// verify step of copy-verify-delete exists for.
type lyingStore struct{ store.Store }

func (l *lyingStore) Get(k string) (string, error) {
	v, err := l.Store.Get(k)
	if err != nil {
		return "", err
	}
	// Lie about the last key the rename copies, so the verification fails
	// only after several entries are already in place.
	if k == store.Key("prod", "jira", store.KindRefresh) {
		return v[:len(v)-1], nil
	}
	return v, nil
}

func TestContextRenameVerifiesTheCopyBeforeDeleting(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	inner := store.NewFake()
	seed(t, inner, "acme", "jira")
	seed(t, inner, "acme", "confluence")
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return &lyingStore{inner}, nil }
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, NewContextCommand())
	_, _, err := runCommand(t, root, "", "context", "rename", "acme", "prod")
	if err == nil {
		t.Fatal("a store that did not keep what was written must not be trusted to delete the original")
	}
	if left, _ := inner.List("atl:acme:"); len(left) != 6 {
		t.Fatalf("the originals were deleted despite the failed verification: %v", left)
	}
	if left, _ := inner.List("atl:prod:"); len(left) != 0 {
		t.Fatalf("the copies made before the failure were not rolled back: %v", left)
	}
}

// nonListingStore is a store whose enumeration returns nothing, standing
// in for a backend whose listing is incomplete or unavailable. Logout must
// still remove all three entries per configured product, because the
// config says which products exist — relying on enumeration alone would
// leave the cached access token behind on exactly such a backend, and §4.4
// then keeps using it for up to two hours.
type nonListingStore struct{ store.Store }

func (nonListingStore) List(string) ([]string, error) { return nil, nil }

func TestLogoutDeletesAllThreeEntriesWithoutEnumeration(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	inner := store.NewFake()
	seed(t, inner, "acme", "jira")
	seed(t, inner, "acme", "confluence")
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return nonListingStore{inner}, nil }
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, NewLogoutCommand())
	if _, _, err := runCommand(t, root, "", "logout", "--context", "acme"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"jira", "confluence"} {
		for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
			if _, err := inner.Get(store.Key("acme", p, k)); err == nil {
				t.Errorf("%s/%s survived the logout", p, k)
			}
		}
	}
}

// TestContextRenameSaveFailureLeavesTheOldNameReachable is review round
// 2's N-2. Moving the whole re-key under the lock put the stale delete
// *before* the config write, so a failed save left the store holding only
// the new keys while the config still named the old context — unreachable
// credentials orphaned under a name no config knows. The delete is now the
// commit step, and the copies are undone when the save fails.
func TestContextRenameSaveFailureLeavesTheOldNameReachable(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	seed(t, fake, "acme", "confluence")

	prevSave := saveConfigFile
	saveConfigFile = func(*config.File, string) error { return errors.New("disk full") }
	t.Cleanup(func() { saveConfigFile = prevSave })

	root := testRoot(t, NewContextCommand())
	if _, _, err := runCommand(t, root, "", "context", "rename", "acme", "prod"); err == nil {
		t.Fatal("a failed save must be reported")
	}

	if left, _ := fake.List("atl:acme:"); len(left) != 6 {
		t.Fatalf("the context named by the config lost its credentials: %v", left)
	}
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if got, err := fake.Get(store.Key("acme", "jira", k)); err != nil || got != string(k)+"-value" {
			t.Fatalf("acme/jira/%s = %q, %v", k, got, err)
		}
	}
	if left, _ := fake.List("atl:prod:"); len(left) != 0 {
		t.Fatalf("a failed save left copies under the new name: %v", left)
	}
	if _, ok := loadWrittenConfig(t).Contexts["acme"]; !ok {
		t.Fatal("the config must still name the old context")
	}
}

// TestDeleteOrphansNamesWhereItLooked: --orphans stays silent about a
// store it cannot open, because looking in a store nothing refers to and
// finding it absent is the normal case. The summary line therefore has to
// say where the search actually went, or "0 orphans" reads as an all-clear
// that was never established.
func TestDeleteOrphansNamesWhereItLooked(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return nil, store.ErrUnavailable }
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, NewContextCommand())
	out, errOut, err := runCommand(t, root, "", "context", "delete", "--orphans")
	if err != nil {
		t.Fatalf("an unopenable store must not fail the sweep: %v", err)
	}
	if errOut != "" {
		t.Fatalf("--orphans must stay quiet about stores it cannot open: %q", errOut)
	}
	if !strings.Contains(out, "unavailable") {
		t.Fatalf("the summary must say the store could not be read: %q", out)
	}

	// And with a working store, it names what it swept.
	useFakeStore(t)
	root = testRoot(t, NewContextCommand())
	out, _, err = runCommand(t, root, "", "context", "delete", "--orphans")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "scanned keyring") {
		t.Fatalf("the summary must name where it looked: %q", out)
	}
}

// twoContextsFileStore is twoContexts with both contexts living in the
// file store, so the store the flags and environment select is one that no
// context refers to — the only shape in which the difference between
// sweeping the referenced stores and sweeping all of them is observable.
const twoContextsFileStore = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    email: me@example.com
    store: file
    products:
      jira:
        credential_kind: api-token
        token_base: site
  other:
    site: other.atlassian.net
    email: me@example.com
    store: file
    products:
      jira:
        credential_kind: api-token
        token_base: site
`

// useStoresByMode gives each store mode its own backing fake, so a test
// can tell which store a command actually opened.
func useStoresByMode(t *testing.T, byMode map[string]store.Store) {
	t.Helper()
	prev := openStore
	openStore = func(sel store.Selection) (store.Store, error) {
		if st, ok := byMode[sel.Mode]; ok {
			return st, nil
		}
		return nil, store.ErrUnavailable
	}
	t.Cleanup(func() { openStore = prev })
}

// TestDeleteOrphansSweepsStoresNoContextPointsAt is the point of the
// broader scan set: an orphan lives by definition in a store nothing
// refers to, so a sweep restricted to the stores the config names could
// never find the interesting case.
func TestDeleteOrphansSweepsStoresNoContextPointsAt(t *testing.T) {
	writeConfig(t, twoContextsFileStore)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	keyringFake, fileFake := store.NewFake(), store.NewFake()
	seed(t, fileFake, "acme", "jira")
	seed(t, keyringFake, "ghost", "jira")
	useStoresByMode(t, map[string]store.Store{"": keyringFake, "keyring": keyringFake, "file": fileFake})

	root := testRoot(t, NewContextCommand())
	out, _, err := runCommand(t, root, "", "context", "delete", "--orphans")
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := keyringFake.List("atl:ghost:"); len(left) != 0 {
		t.Fatalf("the orphan in the unreferenced store survived: %v", left)
	}
	if left, _ := fileFake.List("atl:acme:"); len(left) != 3 {
		t.Fatalf("live entries were removed: %v", left)
	}
	for _, want := range []string{"file", "keyring"} {
		if !strings.Contains(out, want) {
			t.Errorf("the summary must name the %s store it swept: %q", want, out)
		}
	}
}

// TestDeleteOrphansReportsABadStoreFlag: the sweep is deliberately silent
// about stores it cannot open, which would otherwise swallow a typo in
// --store and report "0 orphans" for a run that looked nowhere.
func TestDeleteOrphansReportsABadStoreFlag(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	useFakeStore(t)

	root := testRoot(t, NewContextCommand())
	_, _, err := runCommand(t, root, "", "context", "delete", "--orphans", "--store", "keyrig")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: %v", exitcode.From(err), err)
	}
	if !strings.Contains(err.Error(), "keyrig") {
		t.Fatalf("the message must name the bad value: %v", err)
	}
}

// TestContextDeleteRemovesKeyringEntries is §7 P1 #36: deleting a context
// must never be the thing that creates an orphan.
func TestContextDeleteRemovesKeyringEntries(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	seed(t, fake, "other", "jira")

	root := testRoot(t, NewContextCommand())
	if _, _, err := runCommand(t, root, "", "context", "delete", "acme"); err != nil {
		t.Fatal(err)
	}
	if left, _ := fake.List("atl:acme:"); len(left) != 0 {
		t.Fatalf("delete left %v behind", left)
	}
	if left, _ := fake.List("atl:other:"); len(left) != 3 {
		t.Fatalf("delete touched another context: %v", left)
	}
	if _, ok := loadWrittenConfig(t).Contexts["acme"]; ok {
		t.Fatal("delete must remove the config line")
	}
}

// TestContextDeleteSaveFailureKeepsTheCredentials is review round 3's N-6:
// the delete used to run before the config was saved, so a lock timeout
// left a context in the config with no credentials — the same ordering bug
// as the rename, in pre-existing code.
func TestContextDeleteSaveFailureKeepsTheCredentials(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")

	prevSave := saveConfigFile
	saveConfigFile = func(*config.File, string) error { return errors.New("another atl holds the lock") }
	t.Cleanup(func() { saveConfigFile = prevSave })

	root := testRoot(t, NewContextCommand())
	if _, _, err := runCommand(t, root, "", "context", "delete", "acme"); err == nil {
		t.Fatal("the failed save must be reported")
	}
	if left, _ := fake.List("atl:acme:"); len(left) != 3 {
		t.Fatalf("a failed delete stripped the credentials of a context still in the config: %v", left)
	}
	if _, ok := loadWrittenConfig(t).Contexts["acme"]; !ok {
		t.Fatal("the context must still be in the config")
	}
}

// TestContextRenameSucceedsEvenIfTheOldEntriesLinger: the rename is done
// and the credentials are reachable under the new name, so a script must
// not see a failure. The leftovers are orphans, which auth status reports.
func TestContextRenameSucceedsEvenIfTheOldEntriesLinger(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	inner := store.NewFake()
	seed(t, inner, "acme", "jira")
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return &undeletableStore{Store: inner}, nil }
	t.Cleanup(func() { openStore = prev })

	root := testRoot(t, NewContextCommand())
	_, errOut, err := runCommand(t, root, "", "context", "rename", "acme", "prod")
	if err != nil {
		t.Fatalf("the rename worked; it must not exit non-zero: %v", err)
	}
	if !strings.Contains(errOut, "could not be removed") {
		t.Fatalf("the leftovers must be reported on stderr: %q", errOut)
	}
	if _, err := inner.Get(store.Key("prod", "jira", store.KindRefresh)); err != nil {
		t.Fatalf("the credential must be reachable under the new name: %v", err)
	}
	if _, ok := loadWrittenConfig(t).Contexts["prod"]; !ok {
		t.Fatal("the config must name the new context")
	}
}

// undeletableStore accepts everything except Delete.
type undeletableStore struct{ store.Store }

func (undeletableStore) Delete(string) error { return errors.New("backend refused the delete") }

// TestContextDeleteOrphansRemovesOnlyOrphans: --orphans is a cleanup, not
// a logout. An entry whose context still exists must survive it.
func TestContextDeleteOrphansRemovesOnlyOrphans(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	seed(t, fake, "ghost", "jira")

	root := testRoot(t, NewContextCommand())
	if _, _, err := runCommand(t, root, "", "context", "delete", "--orphans"); err != nil {
		t.Fatal(err)
	}
	if left, _ := fake.List("atl:ghost:"); len(left) != 0 {
		t.Fatalf("--orphans left %v behind", left)
	}
	if left, _ := fake.List("atl:acme:"); len(left) != 3 {
		t.Fatalf("--orphans removed live entries: %v", left)
	}
}

// TestContextListOnAnEmptyConfigIsAnEmptyListAndExit0 is §7 P1 #57. It is
// the command a user runs first on a fresh machine, and an auth error
// there would be a wrong answer to a question about local state.
func TestContextListOnAnEmptyConfigIsAnEmptyListAndExit0(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	root := testRoot(t, NewContextCommand())
	out, _, err := runCommand(t, root, "", "context", "list", "--json")
	if err != nil {
		t.Fatalf("context list on an empty config must succeed: %v", err)
	}
	var got []contextSummary
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if len(got) != 0 {
		t.Fatalf("want an empty list, got %v", got)
	}
	if strings.TrimSpace(out) != "[]" {
		t.Fatalf("want [] rather than null, got %q", out)
	}
}

// TestContextCreateWithCloudIDNeedsNoNetwork is §4.4b: --cloud-id exists
// exactly for the machine where the automatic lookup cannot work, so it
// must not itself depend on the lookup.
func TestContextCreateWithCloudIDNeedsNoNetwork(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	prev := fetchCloudID
	fetchCloudID = func(c1 context.Context, c2 *http.Client, s string) (string, error) {
		t.Error("--cloud-id must not trigger a tenant_info lookup")
		return "", nil
	}
	t.Cleanup(func() { fetchCloudID = prev })

	root := testRoot(t, NewContextCommand())
	if _, _, err := runCommand(t, root, "", "context", "create", "acme",
		"--site", "acme.atlassian.net", "--email", "me@example.com", "--cloud-id", "cid-9"); err != nil {
		t.Fatal(err)
	}
	cfg := loadWrittenConfig(t)
	cc := cfg.Contexts["acme"]
	if cc == nil || cc.CloudID != "cid-9" || cc.Site != "acme.atlassian.net" {
		t.Fatalf("context = %+v", cc)
	}
	if cfg.CurrentContext != "acme" {
		t.Fatalf("the first context created must become the current one, got %q", cfg.CurrentContext)
	}
}

func TestContextUseUnknownNameIsExit1(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	root := testRoot(t, NewContextCommand())
	_, _, err := runCommand(t, root, "", "context", "use", "nope")
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: a typo is a usage mistake, not a missing credential", exitcode.From(err))
	}
	if loadWrittenConfig(t).CurrentContext != "acme" {
		t.Fatal("a failed use must not change current-context")
	}
}

// TestContextKeysUnionCoversAProductNoLongerInTheConfig: enumeration finds
// what the config forgot, the config finds what a backend's listing might
// miss. Either source alone leaves a secret behind on logout.
func TestContextKeysUnionCoversAProductNoLongerInTheConfig(t *testing.T) {
	writeConfig(t, twoContexts)
	cfg := loadWrittenConfig(t)
	fake := store.NewFake()
	// bitbucket is stored but not in the config any more.
	seed(t, fake, "acme", "bitbucket")

	keys := contextKeys(fake, "acme", cfg.Contexts["acme"])
	want := map[string]bool{}
	for _, p := range []string{"jira", "confluence", "bitbucket"} {
		for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
			want[store.Key("acme", p, k)] = true
		}
	}
	// The site binding is swept with the credentials it vouches for, but
	// only for the products the config still names: the bitbucket entries
	// come from the store listing, and this fixture never wrote one.
	for _, p := range []string{"jira", "confluence"} {
		want[store.Key("acme", p, store.KindSiteBinding)] = true
	}
	if len(keys) != len(want) {
		t.Fatalf("keys = %v, want %d entries", keys, len(want))
	}
	for _, k := range keys {
		if !want[k] {
			t.Fatalf("unexpected key %q", k)
		}
	}
}

func TestKeyContextName(t *testing.T) {
	if name, ok := keyContextName("atl:acme:jira:refresh"); !ok || name != "acme" {
		t.Fatalf("got %q, %v", name, ok)
	}
	for _, k := range []string{"gh:acme:jira:refresh", "atl:acme:jira", "atl::jira:refresh", "atl:a:b:c:d"} {
		if _, ok := keyContextName(k); ok {
			t.Errorf("%q must not be read as an atl credential key", k)
		}
	}
}
