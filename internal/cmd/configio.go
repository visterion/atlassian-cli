package cmd

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// allProducts is the fixed set of products a context can serve. It is the
// iteration order for every "for each product" operation (logout, status,
// rename) so output and keyring traversal are deterministic.
var allProducts = []product.Product{product.Jira, product.Confluence, product.Bitbucket}

// rejectUnknownSubcommand makes a grouping command (`atl auth`,
// `atl context`, `atl config`) fail on an argument that is not one of its
// subcommands. Cobra's default for a command with children and no Run is
// to print help and exit 0, which would make `atl auth token` — the
// command spec §4.7 says must not exist — look like it succeeded.
func rejectUnknownSubcommand(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return exitcode.NewError(fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath()))
	}
	return cmd.Help()
}

// loadConfig reads config.yml without taking the lock. It is for read-only
// commands; anything that writes goes through withConfig.
func loadConfig() (*config.File, string, error) {
	path, err := config.Path()
	if err != nil {
		return nil, "", exitcode.NewError(fmt.Errorf("locating the config file: %w", err))
	}
	cfg, err := config.Load(path)
	if err != nil {
		// A parse error, or a file written by a newer atl, is exit 1 with
		// the path named — never a panic and never an auth error (§4.2).
		return nil, path, exitcode.NewError(err)
	}
	return cfg, path, nil
}

// withConfig runs fn against the config file while holding the
// cross-process lock from §4.6, and saves the result if fn returns nil.
// The lock covers read-modify-write as a whole: two `atl context rename`
// runs interleaving would otherwise lose one of them, and the keyring
// re-keying in rename must not overlap with another process reading the
// old key.
//
// A lock timeout is exit 1, never exit 4 (spec §3.4): a script reacting to
// exit 4 with `atl login` must not start a browser flow because another
// atl happened to hold the lock for a moment.
func withConfig(fn func(cfg *config.File, path string) error) error {
	return withConfigCommit(func(cfg *config.File, path string) (configCommit, error) {
		return configCommit{}, fn(cfg, path)
	})
}

// configCommit carries the two halves of an operation whose side effects
// must be ordered around the config write: Commit runs once the new config
// is on disk, Rollback runs if writing it failed. Both run inside the
// §4.6 lock. Either may be nil.
type configCommit struct {
	Commit   func() error
	Rollback func()
}

// withConfigCommit is withConfig for the operation that has work which must
// happen *after* the config is on disk but still under the same lock:
// `atl context rename` deletes the credentials under the old name only once
// the config naming the new one has been saved.
//
// Doing it inside fn instead — as an earlier revision did — meant a failed
// save left the store holding only the new keys while the config still said
// the old name, so the context was unreachable and its credentials orphaned
// under a name no config knew about (review round 2, N-2). The pre-lock
// version could not produce that state; moving the delete under the lock
// without also moving it after the save did.
func withConfigCommit(fn func(cfg *config.File, path string) (configCommit, error)) error {
	path, err := config.Path()
	if err != nil {
		return exitcode.NewError(fmt.Errorf("locating the config file: %w", err))
	}
	unlock, err := config.Lock(filepath.Dir(path))
	if err != nil {
		return exitcode.NewError(err)
	}
	defer unlock()

	cfg, err := config.Load(path)
	if err != nil {
		return exitcode.NewError(err)
	}
	hooks, err := fn(cfg, path)
	if err != nil {
		return err
	}
	if err := saveConfigFile(cfg, path); err != nil {
		if hooks.Rollback != nil {
			hooks.Rollback()
		}
		return exitcode.NewError(fmt.Errorf("writing %s: %w", path, err))
	}
	if hooks.Commit != nil {
		// Still inside the lock: unlock is deferred above.
		return hooks.Commit()
	}
	return nil
}

// saveConfigFile is (*config.File).Save, indirected so a test can make the
// write fail. That failure has a consequence worth pinning: `atl login`
// has already put a token in the store by then, and it must not be left
// behind under a context the config does not know about (review round 1,
// I-1). Permissions are no substitute here — the suite also runs as root,
// where an unwritable directory is not unwritable.
var saveConfigFile = func(cfg *config.File, path string) error { return cfg.Save(path) }

// contextPrefix is the keyring key prefix owned by one context. Every entry
// atl creates starts with "atl:" and carries the context name as its second
// field (spec §4.4), which is what makes logout, rename and orphan cleanup
// enumerable at all.
func contextPrefix(name string) string { return "atl:" + name + ":" }

// keyContextName extracts the context name from a keyring key, reporting
// false for anything that is not an atl key of a documented shape. There
// are two: the product-scoped API-token key atl:{ctx}:{product}:{kind} and
// the OAuth key atl:{ctx}:oauth:{fingerprint}:{kind}, which is not
// product-scoped because a 3LO grant covers every product it was granted
// for (store.OAuthKey). Both are owned by the context in field 2, which is
// all this function answers.
func keyContextName(key string) (string, bool) {
	if !strings.HasPrefix(key, "atl:") {
		return "", false
	}
	parts := strings.Split(key, ":")
	switch {
	case len(parts) == 4 && parts[1] != "":
		return parts[1], true
	case len(parts) == 5 && parts[1] != "" && parts[2] == store.OAuthMarker:
		return parts[1], true
	}
	return "", false
}

// allStoreKinds is every entry kind atl writes under a context: the three
// credential kinds plus the site binding (store.KindSiteBinding, final
// review C-1). The binding is swept with them on purpose — logout, context
// delete and rename each have to take it along, or a re-login would find a
// stale binding, and a rename would leave a credential behind whose binding
// stayed under the old name.
var allStoreKinds = []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret, store.KindSiteBinding}

// contextKeys lists every stored key belonging to name. It unions what the
// store can enumerate with the keys the config says should exist: the
// enumeration is what finds entries for a product no longer in the config,
// and the config-derived list is what still works if a backend's listing is
// incomplete. Either source alone would leave a secret behind on logout.
func contextKeys(st store.Store, name string, cc *config.Context) []string {
	seen := map[string]bool{}
	var out []string
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if listed, err := st.List(contextPrefix(name)); err == nil {
		for _, k := range listed {
			add(k)
		}
	}
	for _, p := range productsOf(cc) {
		for _, kind := range allStoreKinds {
			add(store.Key(name, string(p), kind))
		}
	}
	// The OAuth keys are not derivable from the product list — they hang
	// off the client id — so every app the context names contributes its
	// own set. Without this, a store whose List is incomplete would leave
	// a live refresh token behind on logout.
	for _, fp := range oauthFingerprints(cc) {
		for _, kind := range allStoreKinds {
			add(store.OAuthKey(name, fp, kind))
		}
	}
	return out
}

// oauthFingerprints lists the client-id fingerprints the context's products
// refer to, deduplicated: products sharing one app share one grant and
// therefore one fingerprint.
func oauthFingerprints(cc *config.Context) []string {
	var out []string
	for _, p := range productsOf(cc) {
		pc := cc.Products[string(p)]
		if pc == nil || pc.OAuth == nil || pc.OAuth.ClientID == "" {
			continue
		}
		out = appendUnique(out, store.Fingerprint(pc.OAuth.ClientID))
	}
	return out
}

// productsOf returns the products configured in cc, in allProducts order.
func productsOf(cc *config.Context) []product.Product {
	if cc == nil {
		return nil
	}
	var out []product.Product
	for _, p := range allProducts {
		if pc, ok := cc.Products[string(p)]; ok && pc != nil {
			out = append(out, p)
		}
	}
	return out
}

// deleteKeys removes every key, treating "not found" as success — logout
// must not fail because one of the three entries was never written (an
// api-token context has no client secret).
func deleteKeys(st store.Store, keys []string) error {
	for _, k := range keys {
		if err := st.Delete(k); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("deleting %s: %w", k, err)
		}
	}
	return nil
}

// resolveContextName applies the precedence from §4.2 for a command that
// may also name the context positionally. The positional argument is the
// most specific statement of intent and therefore wins over --context,
// which in turn beats ATL_CONTEXT and current-context (contextName).
func resolveContextName(arg string, fromFlagOrEnv string, cfg *config.File) (string, error) {
	if arg != "" {
		return arg, nil
	}
	if fromFlagOrEnv != "" {
		return fromFlagOrEnv, nil
	}
	if cfg.CurrentContext != "" {
		return cfg.CurrentContext, nil
	}
	return "", exitcode.NewError(fmt.Errorf("no context selected: name one as an argument, pass --context, or run atl login"))
}
