package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/ufelmann/atlassian-cli/internal/auth/store"
	"github.com/ufelmann/atlassian-cli/internal/config"
)

// openStore is store.Open, indirected so a test can substitute a fake
// keyring without an OS keyring, a D-Bus session or a temp file.
var openStore = store.Open

// storeFlags are the credential-store flags of `atl login` (spec §3.1).
// They describe where the credential *goes*; --token-stdin describes where
// it comes *from*. Keeping those two axes apart is what makes the headless
// path in §4.4 work at all — stdin is already carrying the token, so the
// Argon2id passphrase has to arrive through a different channel.
type storeFlags struct {
	mode           string
	passphraseFile string
	insecure       bool
}

func registerStoreFlags(c *cobra.Command, f *storeFlags) {
	c.Flags().StringVar(&f.mode, "store", "", "credential store: keyring (default), file or insecure")
	c.Flags().StringVar(&f.passphraseFile, "passphrase-file", "", "file holding the passphrase for --store file")
	c.Flags().BoolVar(&f.insecure, "insecure-storage", false, "shorthand for --store insecure")
}

// storeSelection turns flags and environment into a store.Selection. f may
// be nil for commands that have no store flags of their own (every command
// that only *reads* a credential); the environment alone then decides.
//
// The passphrase is read from --passphrase-file or ATL_STORE_PASSPHRASE and
// never from argv (spec §4.4, §4.7).
func storeSelection(f *storeFlags) (store.Selection, error) {
	mode := ""
	passphraseFile := ""
	if f != nil {
		mode = f.mode
		passphraseFile = f.passphraseFile
		if f.insecure {
			if mode != "" && mode != "insecure" {
				return store.Selection{}, fmt.Errorf("--insecure-storage contradicts --store %s: pick one", mode)
			}
			mode = "insecure"
		}
	}
	if mode == "" {
		mode = os.Getenv("ATL_STORE")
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
	if passphraseFile != "" {
		raw, err := os.ReadFile(passphraseFile)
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

// defaultStorePath places the file-backed stores next to config.yml, so a
// user who chose --store file once does not have to repeat the location on
// every later invocation. The keyring mode has no path at all.
func defaultStorePath(mode string) (string, error) {
	switch mode {
	case "file", "insecure":
	default:
		return "", nil
	}
	cfgPath, err := config.Path()
	if err != nil {
		return "", err
	}
	name := "credentials.enc"
	if mode == "insecure" {
		name = "credentials.json"
	}
	return filepath.Join(filepath.Dir(cfgPath), name), nil
}
