package cmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/product"
)

// Spec §3.3 makes --json a contract: the keys of these documents are what
// a script or an agent parses, so renaming one is a breaking change no
// matter how the Go field behind it is spelled.
//
// The assertions below therefore run against the *raw* output. Six of
// these keys were already covered, and six were not — credential_kind,
// token_base, last_rotation_at, account_id, store and
// bitbucket_workspace could each be renamed with the whole suite green
// (final review X-4). Every assertion that went through a Go struct was
// worthless here for exactly one reason: `json:"credential_kind"` and the
// field it decorates rename together, so a struct-mediated round trip
// agrees with itself whatever the wire name has become.
//
// The key *set* is pinned, not just the individual names, so an added key
// also has to be a deliberate act: an unannounced addition is how a
// consumer's exhaustive switch starts failing.

// jsonKeys returns the sorted key set of one JSON object, decoded straight
// off the bytes a command wrote rather than through any Go type.
func jsonKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("output is not a JSON object: %v\n%s", err, raw)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func assertKeys(t *testing.T, what string, raw []byte, want []string) map[string]json.RawMessage {
	t.Helper()
	got := jsonKeys(t, raw)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s --json keys = %v, want %v: §3.3 makes these a contract, so both a rename and an addition are breaking\n%s", what, got, want, raw)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestAuthStatusJSONKeysAreAContract pins every key of
// `atl auth status --json` on a config shaped so that no omitempty field
// is omitted: an API-token product with a recorded expiry, a 3LO product
// with a recorded rotation (which is what produces grant_lapses_at), an
// orphan credential and a readable store.
func TestAuthStatusJSONKeysAreAContract(t *testing.T) {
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
        token_expires_at: 2026-09-01T00:00:00Z
        last_rotation_at: 2026-08-01T00:00:00Z
      confluence:
        credential_kind: atlassian-oauth
        last_rotation_at: 2026-08-01T00:00:00Z
        oauth:
          client_id: client-1
`)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	if err := fake.Set("atl:ghost:jira:refresh", "orphaned"); err != nil {
		t.Fatal(err)
	}

	out, _, _ := runCommand(t, testRoot(t, newAuthStatusCommand()), "", "status", "--json")

	top := assertKeys(t, "atl auth status", []byte(out), []string{
		"contexts", "orphan_credentials", "stores",
	})

	var contexts []json.RawMessage
	if err := json.Unmarshal(top["contexts"], &contexts); err != nil || len(contexts) != 1 {
		t.Fatalf("contexts = %s (%v)", top["contexts"], err)
	}
	ctxKeys := assertKeys(t, "atl auth status .contexts[]", contexts[0], []string{
		"name", "site", "email", "current", "products",
	})

	var products []json.RawMessage
	if err := json.Unmarshal(ctxKeys["products"], &products); err != nil || len(products) != 2 {
		t.Fatalf("products = %s (%v)", ctxKeys["products"], err)
	}
	// products[0] is confluence (sorted by allProducts order), the 3LO
	// one, which is the only shape carrying grant_lapses_at.
	var byProduct = map[string]json.RawMessage{}
	for _, p := range products {
		var probe struct {
			Product string `json:"product"`
		}
		if err := json.Unmarshal(p, &probe); err != nil {
			t.Fatal(err)
		}
		byProduct[probe.Product] = p
	}
	assertKeys(t, "atl auth status .contexts[].products[] (api-token)", byProduct["jira"], []string{
		"product", "credential_kind", "token_base", "token_expires_at",
		"last_rotation_at", "credential_stored", "store_readable",
	})
	assertKeys(t, "atl auth status .contexts[].products[] (3LO)", byProduct["confluence"], []string{
		"product", "credential_kind", "last_rotation_at", "grant_lapses_at",
		"credential_stored", "store_readable",
	})

	var stores []json.RawMessage
	if err := json.Unmarshal(top["stores"], &stores); err != nil || len(stores) == 0 {
		t.Fatalf("stores = %s (%v)", top["stores"], err)
	}
	assertKeys(t, "atl auth status .stores[]", stores[0], []string{"store", "readable"})

	// orphan_credentials is a list of raw keys, not objects; its presence
	// is asserted above and its content here, because a consumer greps it
	// for the key it is about to delete.
	if !strings.Contains(out, `"orphan_credentials":["atl:ghost:jira:refresh"]`) {
		t.Fatalf("orphan_credentials must carry the raw store keys: %s", out)
	}
}

// TestAuthStatusJSONStoreErrorKeyIsAContract covers the one storeStatus
// key the happy path omits. It is the key a script reads to tell "no
// credential" from "could not look", which is the whole reason the object
// exists (review round 3, N-5).
func TestAuthStatusJSONStoreErrorKeyIsAContract(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return nil, errors.New("the keyring is unavailable") }
	t.Cleanup(func() { openStore = prev })

	out, _, _ := runCommand(t, testRoot(t, newAuthStatusCommand()), "", "status", "--json")
	var top struct {
		Stores []json.RawMessage `json:"stores"`
	}
	if err := json.Unmarshal([]byte(out), &top); err != nil || len(top.Stores) == 0 {
		t.Fatalf("stores = %s (%v)", out, err)
	}
	assertKeys(t, "atl auth status .stores[] (unreadable)", top.Stores[0], []string{"store", "readable", "error"})
}

// TestWhoamiJSONKeysAreAContract pins `atl whoami --json`, whose
// account_id is the key an agent uses to identify the authenticated
// principal.
func TestWhoamiJSONKeysAreAContract(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
	out, _, err := runCommand(t, testRoot(t, newWhoamiCommand(resolve)), "", "whoami", "--json")
	if err != nil {
		t.Fatal(err)
	}
	assertKeys(t, "atl whoami", []byte(out), []string{
		"context", "site", "product", "account_id", "display_name", "email",
	})
}

// TestContextJSONKeysAreAContract pins `atl context list --json` and
// `atl context show --json`, which share contextSummary.
// bitbucket_workspace is the key `atl bitbucket` commands depend on and
// the one a script reads to find out why they refuse to run.
func TestContextJSONKeysAreAContract(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    bitbucket_workspace: ws
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
`)
	t.Setenv("ATL_CONTEXT", "")
	useFakeStore(t)

	listOut, _, err := runCommand(t, testRoot(t, NewContextCommand()), "", "context", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal([]byte(listOut), &entries); err != nil || len(entries) != 1 {
		t.Fatalf("context list = %s (%v)", listOut, err)
	}
	want := []string{"name", "site", "cloud_id", "bitbucket_workspace", "email", "products", "current"}
	assertKeys(t, "atl context list []", entries[0], want)

	showOut, _, err := runCommand(t, testRoot(t, NewContextCommand()), "", "context", "show", "acme", "--json")
	if err != nil {
		t.Fatal(err)
	}
	assertKeys(t, "atl context show", []byte(showOut), want)
}
