//go:build linux

package cmd_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/cmd"
	"github.com/visterion/atlassian-cli/internal/config"
)

// TestLoginAsksForTheTokenValidityAtATerminal drives `atl login` through a
// real pseudo-terminal, because the interactive half of spec §3.5 is only
// reachable when stdin actually is one: the token comes from a hidden
// prompt (term.ReadPassword needs a real tty to turn echo off) and the
// validity is *asked for* rather than defaulted. Every other login test in
// this package runs the headless path, where both questions are skipped —
// so without this one, "atl asks how long the token is valid" would be an
// untested claim.
//
// This is a Bitbucket-only login: no site host means no cloud id lookup
// and no probe (§4.3), so the whole exchange is local.
func TestLoginAsksForTheTokenValidityAtATerminal(t *testing.T) {
	master, slave, err := openPTY()
	if err != nil {
		t.Skipf("no pty available: %v", err)
	}
	defer master.Close()
	defer slave.Close()

	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("ATL_STORE", "insecure")
	t.Setenv("ATL_STORE_FILE", filepath.Join(dir, "creds.json"))
	t.Setenv("ATL_STORE_PASSPHRASE", "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")

	// The answers are written up front; the pty's line discipline hands
	// them to the process one line per read, which is exactly why the
	// line-buffered prompt helper cannot swallow the token here.
	if _, err := master.WriteString("s3cret-typed\n45\n"); err != nil {
		t.Fatal(err)
	}

	realStdin := os.Stdin
	os.Stdin = slave
	defer func() { os.Stdin = realStdin }()

	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(cmd.NewLoginCommand())

	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetIn(slave)
	root.SetArgs([]string{"login", "--context", "bb", "--product", "bitbucket", "--email", "me@example.com"})

	before := time.Now()
	if err := root.Execute(); err != nil {
		t.Fatalf("interactive login: %v (stderr %q)", err, errBuf.String())
	}

	if !strings.Contains(errBuf.String(), "How many days is this token valid?") {
		t.Fatalf("login must ask for the token validity at a terminal; prompts were %q", errBuf.String())
	}
	if strings.Contains(errBuf.String(), "s3cret-typed") || strings.Contains(out.String(), "s3cret-typed") {
		t.Fatal("the typed token must never be echoed back into the output")
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pc := cfg.Contexts["bb"].Products["bitbucket"]
	if pc.TokenExpiresAt == nil {
		t.Fatal("the answered validity must be recorded")
	}
	if got := pc.TokenExpiresAt.Sub(before); got < 44*24*time.Hour || got > 46*24*time.Hour {
		t.Fatalf("recorded validity is %v away, want about 45 days", got)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "creds.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "s3cret-typed") {
		t.Fatalf("the typed token was not stored: %s", raw)
	}
}
