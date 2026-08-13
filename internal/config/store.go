package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/visterion/atlassian-cli/internal/ownerfile"
)

func Path() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "atl", "config.yml"), nil
}

func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- every caller passes config.Path()'s own os.UserConfigDir()-derived path, never attacker- or network-supplied input
	if os.IsNotExist(err) {
		return &File{Version: SchemaVersion, Contexts: map[string]*Context{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var generic map[string]any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	var f File
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if f.Version > SchemaVersion {
		return nil, fmt.Errorf("%s was written by a newer atl (schema version %d, this build understands %d); upgrade atl instead of letting it guess", path, f.Version, SchemaVersion)
	}
	if f.Contexts == nil {
		f.Contexts = map[string]*Context{}
	}
	f.unknown = generic
	return &f, nil
}

func (f *File) Save(path string) error {
	// A File built in code (not round-tripped through Load) has Version
	// unset. Stamp it so this build's output is never mistaken for a legacy
	// document by future migration logic keying on the version (I-2).
	if f.Version == 0 {
		f.Version = SchemaVersion
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	merged := map[string]any{}
	for k, v := range f.unknown {
		merged[k] = v
	}
	// Re-marshal the typed view and overlay it so known fields win while
	// unknown ones survive.
	typed, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	var typedMap map[string]any
	if err := yaml.Unmarshal(typed, &typedMap); err != nil {
		return err
	}
	mergeInto(merged, typedMap)
	// mergeInto only adds and overwrites; it can never remove a key that
	// used to exist in f.unknown but is no longer present in the typed
	// view (a deleted context, a cleared scalar). Without this prune step
	// Save is append-only and `atl context delete` / `atl logout --purge`
	// could never actually remove a context or its credential_exec command.
	pruneKnown(merged, typedMap)

	out, err := yaml.Marshal(merged)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Don't rely on os.CreateTemp's own default mode (0600 on Unix) to make
	// this file owner-only: that default is stdlib-internal behaviour, not
	// something this package controls or a test can pin. Widen to 0644 first
	// and then narrow back to 0600 so the permission is genuinely set by
	// this code — a test asserting 0600 must fail if the narrowing Chmod
	// below is ever deleted. (A prior "cleanup" collapsed this to a single
	// Chmod(0o600), reasoning that CreateTemp never produces anything wider
	// anyway; that made TestSaveIsOwnerOnly pass even with the chmod call
	// removed entirely, since it was then only pinning CreateTemp's default.
	// Do not repeat that "simplification".)
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close() // #nosec G104 -- Chmod's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close() // #nosec G104 -- Chmod's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		tmp.Close() // #nosec G104 -- Write's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	// Sync before Close/Rename: the rename is atomic against other
	// processes, but without fsync a power loss can surface the renamed
	// file zero-length or truncated (I-3).
	if err := tmp.Sync(); err != nil {
		tmp.Close() // #nosec G104 -- Sync's own error above is already being returned; a Close error here would be strictly less informative
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// Windows has no 0600. Go's Chmod there only toggles the read-only
	// attribute, and os.Stat reports a synthesized 0666 for anything not
	// read-only regardless of the real ACL, so the two Chmod calls above
	// restrict nothing on that platform: config.yml was inheriting whatever
	// its parent directory granted. Spec §4.2 requires "0600 bzw.
	// Owner-only-ACL" for this file, and it requires it precisely because
	// credential_exec makes config.yml a code-execution path (§4.7) —
	// whoever can write it chooses the command that runs as the user. The
	// credential store already did this (internal/auth/store/file.go); the
	// config file, the more dangerous of the two, did not.
	if err := ownerfile.LockDown(path); err != nil {
		return fmt.Errorf("restricting access to %s: %w", path, err)
	}
	// The rename is atomic against other processes reading the file, but
	// without fsyncing the directory entry a power loss can still lose the
	// rename itself even though I-3 already made the write it points at
	// durable.
	return syncDir(filepath.Dir(path))
}

// mergeInto overlays src onto dst, recursing into nested maps so that an
// unknown key inside a known section survives too.
func mergeInto(dst, src map[string]any) {
	for k, v := range src {
		if sub, ok := v.(map[string]any); ok {
			if existing, ok := dst[k].(map[string]any); ok {
				mergeInto(existing, sub)
				continue
			}
		}
		dst[k] = v
	}
}

// knownFileKeys, knownContextKeys, knownProductKeys, knownExecKeys and
// knownOAuthKeys are the schema's YAML keys at each nesting level. pruneKnown
// uses them to tell "field the schema knows about but the typed value
// omitted" (must be deleted) apart from "key the schema has never heard of"
// (must survive untouched). Each list must match its struct's yaml tags
// exactly — TestKnownKeyAllowlistsMatchSchemaFields fails if they drift.
var (
	knownFileKeys    = []string{"version", "current-context", "contexts"}
	knownContextKeys = []string{"site", "cloud_id", "bitbucket_workspace", "email", "store", "products", "credential_exec"}
	knownProductKeys = []string{"credential_kind", "token_base", "oauth", "access_token_expires_at", "token_expires_at", "last_rotation_at"}
	// knownExecKeys and knownOAuthKeys cover credential_exec and oauth, the
	// two struct-valued fields one level below a context/product. Pruning
	// used to stop at knownContextKeys/knownProductKeys, so a cleared
	// ExecSpec.Args or .Env (or OAuthSpec.Scopes) survived on disk — on
	// exactly the code-execution path 0600 exists for (N-1).
	knownExecKeys  = []string{"command", "args", "env", "timeout"}
	knownOAuthKeys = []string{"client_id", "scopes"}
)

// pruneKnown makes the merge authoritative for keys the schema knows about:
// any known key missing from the freshly marshalled typed view (typed) is
// deleted from merged, and any context or product present in merged but
// absent from typed (i.e. removed from the Go struct since Load) is deleted
// wholesale. Keys pruneKnown has never heard of are left alone, so an
// unknown field nested inside a context that still exists survives —
// mergeInto already carried it forward.
func pruneKnown(merged, typed map[string]any) {
	pruneKeys(merged, typed, knownFileKeys)

	mergedContexts, _ := merged["contexts"].(map[string]any)
	typedContexts, _ := typed["contexts"].(map[string]any)
	if mergedContexts == nil {
		return
	}
	for name, mCtxAny := range mergedContexts {
		tCtxAny, stillExists := typedContexts[name]
		if !stillExists {
			delete(mergedContexts, name)
			continue
		}
		mCtx, ok1 := mCtxAny.(map[string]any)
		tCtx, ok2 := tCtxAny.(map[string]any)
		if !ok1 || !ok2 {
			continue
		}
		pruneKeys(mCtx, tCtx, knownContextKeys)

		if mExec, ok := mCtx["credential_exec"].(map[string]any); ok {
			if tExec, ok := tCtx["credential_exec"].(map[string]any); ok {
				pruneKeys(mExec, tExec, knownExecKeys)
				overwriteFlatMap(mExec, tExec, "env")
			}
		}

		mProducts, _ := mCtx["products"].(map[string]any)
		tProducts, _ := tCtx["products"].(map[string]any)
		if mProducts == nil {
			continue
		}
		for pname, mProdAny := range mProducts {
			tProdAny, stillExists := tProducts[pname]
			if !stillExists {
				delete(mProducts, pname)
				continue
			}
			mProd, ok1 := mProdAny.(map[string]any)
			tProd, ok2 := tProdAny.(map[string]any)
			if !ok1 || !ok2 {
				continue
			}
			pruneKeys(mProd, tProd, knownProductKeys)

			if mOAuth, ok := mProd["oauth"].(map[string]any); ok {
				if tOAuth, ok := tProd["oauth"].(map[string]any); ok {
					pruneKeys(mOAuth, tOAuth, knownOAuthKeys)
				}
			}
		}
	}
}

// overwriteFlatMap replaces dst[key] with src[key] wholesale when src has
// it. It exists for map[string]string-valued fields like ExecSpec.Env:
// mergeInto recurses into them like any other nested map and only adds or
// overwrites entries, so a removed env var would otherwise survive even
// after pruneKeys deletes the whole key when it's nil. Unlike a struct
// section, a flat user map has no "unknown key from a newer atl" concept to
// preserve — the typed value is always the complete, authoritative one.
func overwriteFlatMap(dst, src map[string]any, key string) {
	if v, ok := src[key]; ok {
		dst[key] = v
	}
}

// pruneKeys deletes every key in keys from dst that is not present in src.
func pruneKeys(dst, src map[string]any, keys []string) {
	for _, k := range keys {
		if _, ok := src[k]; !ok {
			delete(dst, k)
		}
	}
}
