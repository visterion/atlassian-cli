package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
)

// openStore is store.Open, indirected so a test can substitute a fake
// keyring without an OS keyring, a D-Bus session or a temp file.
var openStore = store.Open

// Store modes, as they appear in --store, ATL_STORE and the config's
// per-context `store` field.
const (
	storeKeyring  = "keyring"
	storeFile     = "file"
	storeInsecure = "insecure"
)

// RegisterStoreFlags registers the credential-store flags on the root
// command's persistent flag set. They are global rather than login-only
// (spec §3.1's amended flag table): every command that touches a
// credential has to be able to say which store it lives in, and a flag
// that existed only on `atl login` would leave `atl api` with no way to
// reach a credential it had just written.
//
// The flags describe where a credential *goes* or *comes from*;
// --token-stdin describes the channel the token itself arrives on. Keeping
// those two axes apart is what makes the headless path in §4.4 work at
// all — stdin is already carrying the token, so the Argon2id passphrase
// has to arrive through a different channel.
func RegisterStoreFlags(fs *pflag.FlagSet) {
	fs.String("store", "", "credential store to use for this invocation: keyring (OS secret store), file (passphrase-encrypted) or insecure (plaintext). Precedence is --store > ATL_STORE > the store recorded on the context > keyring")
	fs.String("passphrase-file", "", "file holding the passphrase for --store file, trailing newline stripped; the alternative is ATL_STORE_PASSPHRASE. Never an argument, and never the same stdin --token-stdin uses")
	fs.Bool("insecure-storage", false, "shorthand for --store insecure (plaintext on disk); combining it with a contradicting --store is a usage error")
}

// storeFlags is the parsed form of the three flags above.
type storeFlags struct {
	mode           string
	passphraseFile string
	insecure       bool
}

// storeFlagsFrom reads the global store flags off cmd, tolerating their
// absence so a command constructed outside the real root (a test) still
// works. Flags cobra does not know about simply read as unset.
func storeFlagsFrom(cmd *cobra.Command) storeFlags {
	f := storeFlags{}
	if cmd == nil {
		return f
	}
	if v, err := cmd.Flags().GetString("store"); err == nil {
		f.mode = v
	}
	if v, err := cmd.Flags().GetString("passphrase-file"); err == nil {
		f.passphraseFile = v
	}
	if v, err := cmd.Flags().GetBool("insecure-storage"); err == nil {
		f.insecure = v
	}
	return f
}

// storeSelection decides which credential store to open for one context.
//
// Precedence is flag > environment > the context's recorded `store` field
// (spec §4.2). The recorded value is the default rather than the winner so
// that a one-off `--store insecure` or an ATL_STORE in a CI job still
// works, while the ordinary case — log in once with --store file, then
// never think about it again — needs nothing repeated.
//
// The passphrase is read from --passphrase-file or ATL_STORE_PASSPHRASE
// and never from argv (spec §4.4, §4.7).
func storeSelection(cmd *cobra.Command, contextStore string) (store.Selection, error) {
	f := storeFlagsFrom(cmd)

	mode := f.mode
	if f.insecure {
		if mode != "" && mode != storeInsecure {
			return store.Selection{}, fmt.Errorf("--insecure-storage contradicts --store %s: pick one", mode)
		}
		mode = storeInsecure
	}
	if mode == "" {
		mode = os.Getenv("ATL_STORE")
	}
	if mode == "" {
		mode = contextStore
	}
	if err := validateStoreMode(mode); err != nil {
		return store.Selection{}, err
	}

	path := os.Getenv("ATL_STORE_FILE")
	if path == "" {
		var err error
		path, err = defaultStorePath(mode)
		if err != nil {
			return store.Selection{}, err
		}
	}

	passphrase := []byte(os.Getenv("ATL_STORE_PASSPHRASE"))
	if f.passphraseFile != "" {
		raw, err := os.ReadFile(f.passphraseFile)
		if err != nil {
			return store.Selection{}, fmt.Errorf("reading --passphrase-file: %w", err)
		}
		// Trim the trailing newline an editor or `echo` leaves behind; a
		// passphrase that differed by an invisible byte depending on how
		// the file was written would be undebuggable.
		passphrase = []byte(strings.TrimRight(string(raw), "\r\n"))
	}

	return store.Selection{Mode: mode, Path: path, Passphrase: passphrase}, nil
}

// validateStoreMode rejects a mode nothing understands here rather than
// letting store.Open report it later, so `atl config set contexts.x.store
// keyrig` fails where it is typed.
func validateStoreMode(mode string) error {
	switch mode {
	case "", storeKeyring, storeFile, storeInsecure:
		return nil
	}
	return fmt.Errorf("unknown store mode %q: expected %s, %s or %s", mode, storeKeyring, storeFile, storeInsecure)
}

// defaultStorePath places the file-backed stores next to config.yml, so a
// user who chose --store file once does not have to repeat the location on
// every later invocation. The keyring mode has no path at all.
func defaultStorePath(mode string) (string, error) {
	switch mode {
	case storeFile, storeInsecure:
	default:
		return "", nil
	}
	cfgPath, err := config.Path()
	if err != nil {
		return "", err
	}
	name := "credentials.enc"
	if mode == storeInsecure {
		name = "credentials.json"
	}
	return filepath.Join(filepath.Dir(cfgPath), name), nil
}

// openStoreFor opens the store belonging to one context.
func openStoreFor(cmd *cobra.Command, cc *config.Context) (store.Store, error) {
	sel, err := storeSelection(cmd, contextStoreMode(cc))
	if err != nil {
		return nil, err
	}
	return openStore(sel)
}

func contextStoreMode(cc *config.Context) string {
	if cc == nil {
		return ""
	}
	return cc.Store
}

// storeStatus is one store's outcome, reported in `atl auth status --json`.
// A program has to be able to tell "this credential is missing" from "this
// store could not be read" without parsing English prose off stderr
// (review round 3, N-5).
type storeStatus struct {
	Store    string `json:"store"`
	Readable bool   `json:"readable"`
	Error    string `json:"error,omitempty"`
}

// storeScan is the result of opening a set of credential stores: the ones
// that opened, and the outcome for each. Callers need the failure list,
// not just the successes: "found nothing" and "could not look" are
// different answers, and reporting the second as the first is how a
// degraded keyring turns into a false "you are not logged in" (review
// round 2, N-3).
type storeScan struct {
	Stores []store.Store
	Status []storeStatus
	// byMode answers "was the store this context names readable?", keyed
	// by the mode string the caller asked with (the context's `store`
	// field, or "" for the flag/environment default).
	byMode map[string]bool
}

// modeReadable reports whether the store a context names could be opened.
// A mode that was never scanned counts as unreadable rather than readable:
// nothing was learned about it, and the caller's question is "may I trust
// an absent credential here?".
func (s storeScan) modeReadable(mode string) bool { return s.byMode[mode] }

func (s storeScan) scannedLabels() []string {
	var out []string
	for _, st := range s.Status {
		if st.Readable {
			out = appendUnique(out, st.Store)
		}
	}
	return out
}

func (s storeScan) unavailableLabels() []string {
	var out []string
	for _, st := range s.Status {
		if !st.Readable {
			out = appendUnique(out, st.Store)
		}
	}
	return out
}

func (s storeScan) anyUnavailable() bool { return len(s.unavailableLabels()) > 0 }

// configuredStoreModes lists the store modes the config itself names, one
// per context. It is what `atl auth status` scans: status reports on
// configured contexts, so opening a store no context refers to would only
// produce a warning about a keyring nobody asked for.
func configuredStoreModes(cfg *config.File) []string {
	var modes []string
	for _, name := range sortedContextNames(cfg) {
		modes = append(modes, cfg.Contexts[name].Store)
	}
	return modes
}

// allStoreModes adds the mode the flags and environment select on their
// own. It is what `atl context delete --orphans` sweeps: an orphan lives
// by definition in a store no context points at, so a sweep restricted to
// the referenced stores could never find the interesting case.
func allStoreModes(cfg *config.File) []string {
	return append(configuredStoreModes(cfg), "")
}

// scanStores opens each distinct store named by modes. warn may be nil, in
// which case failures are recorded in the result but not reported —
// `--orphans` stays quiet about a store it cannot open, because its whole
// job is looking in places nothing refers to, and names what it swept in
// its summary line instead.
func scanStores(cmd *cobra.Command, modes []string, warn io.Writer) storeScan {
	scan := storeScan{byMode: map[string]bool{}}
	seen := map[string]store.Store{}
	for _, mode := range modes {
		sel, err := storeSelection(cmd, mode)
		if err != nil {
			if warn != nil {
				fmt.Fprintf(warn, "atl: cannot work out which credential store to read: %v\n", err)
			}
			scan.byMode[mode] = false
			scan.Status = append(scan.Status, storeStatus{Store: storeLabel(mode), Error: err.Error()})
			continue
		}
		key := sel.Mode + "\x00" + sel.Path
		if st, done := seen[key]; done {
			scan.byMode[mode] = st != nil
			continue
		}
		st, err := openStore(sel)
		if err != nil {
			if warn != nil {
				fmt.Fprintf(warn, "atl: cannot read the %s credential store, so stored-credential and orphan information from it is missing: %v\n", storeLabel(sel.Mode), err)
			}
			seen[key] = nil
			scan.byMode[mode] = false
			scan.Status = append(scan.Status, storeStatus{Store: storeLabel(sel.Mode), Error: err.Error()})
			continue
		}
		seen[key] = st
		scan.byMode[mode] = true
		scan.Stores = append(scan.Stores, st)
		scan.Status = append(scan.Status, storeStatus{Store: storeLabel(sel.Mode), Readable: true})
	}
	return scan
}

// Summary names where the command actually looked, so that a "0 orphans"
// line is never mistaken for an all-clear when a store could not be opened.
func (s storeScan) Summary() string {
	parts := []string{}
	if scanned := s.scannedLabels(); len(scanned) > 0 {
		parts = append(parts, "scanned "+strings.Join(scanned, ", "))
	} else {
		parts = append(parts, "scanned nothing")
	}
	if unavailable := s.unavailableLabels(); len(unavailable) > 0 {
		parts = append(parts, strings.Join(unavailable, ", ")+" unavailable")
	}
	return strings.Join(parts, "; ")
}

func appendUnique(list []string, v string) []string {
	for _, e := range list {
		if e == v {
			return list
		}
	}
	return append(list, v)
}

func storeLabel(mode string) string {
	if mode == "" {
		return storeKeyring
	}
	return mode
}
