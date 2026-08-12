package cmd_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/cli"
)

// TestVersionCommandRendersPipeShapedJSONWhenOutputIsRedirected pins the
// wiring, not just the render primitives underneath it: it drives the real
// command tree (cli.NewRoot(), the same constructor cmd/atl/main.go uses)
// with cobra's output redirected to plain bytes.Buffers, and asserts
// `atl version` renders compact, valid JSON on stdout. internal/cmd had no
// test files at all before this — review round 2 (N-5) flagged that as the
// project's recurring defect in miniature: AsFile and DetectOptions were
// tested, but nothing pinned that NewVersionCommand actually calls them
// with cmd.OutOrStdout()/cmd.ErrOrStderr() rather than, say, hard-coded
// os.Stdout/os.Stderr. That distinction matters for Task 8, which adds a
// whole family of commands to this package that will copy whatever
// pattern is established here.
func TestVersionCommandRendersPipeShapedJSONWhenOutputIsRedirected(t *testing.T) {
	root := cli.NewRoot()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"version"})

	if err := root.Execute(); err != nil {
		t.Fatalf("Execute() = %v", err)
	}

	assertCompactJSONVersion(t, stdout.String())
}

// TestVersionCommandUsesRedirectedStreamForTTYDetection is the test that
// actually distinguishes the fixed wiring from the regression: a
// bytes.Buffer and this test binary's own (non-terminal, in every
// environment this was run in) os.Stdout both report "not a terminal", so
// a test that only redirects cobra's output — as the one above does —
// would pass identically whether NewVersionCommand's RunE detects TTY-ness
// from cmd.OutOrStdout() (correct) or from the real os.Stdout by name (the
// bug review round 2 fixed). To force a real, environment-independent
// difference, this test swaps the process-wide os.Stdout for the slave end
// of a real pseudo-terminal — a genuine character device term.IsTerminal
// recognises — while leaving cobra's own writer as an ordinary
// bytes.Buffer. If version.go is ever reverted to read os.Stdout/os.Stderr
// directly, DetectOptions sees the swapped-in pty and reports
// StdoutIsTTY=true, so UseJSON() returns false with no --json flag, and
// the buffer ends up holding the human-readable "atl dev (none)" line
// instead of JSON — which the assertions below reject.
func TestVersionCommandUsesRedirectedStreamForTTYDetection(t *testing.T) {
	ptyMaster, ptySlave, err := openPTY()
	if err != nil {
		t.Skipf("no usable pty in this environment: %v", err)
	}
	defer ptyMaster.Close()
	defer ptySlave.Close()

	origStdout := os.Stdout
	os.Stdout = ptySlave
	defer func() { os.Stdout = origStdout }()

	root := cli.NewRoot()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"version"})

	if err := root.Execute(); err != nil {
		t.Fatalf("Execute() = %v", err)
	}

	assertCompactJSONVersion(t, stdout.String())
}

func assertCompactJSONVersion(t *testing.T, stdout string) {
	t.Helper()

	got := strings.TrimSpace(stdout)
	if strings.Contains(got, "\n") {
		t.Fatalf("stdout is not compact, single-line JSON (TTY detection likely keyed off the wrong stream): %q", stdout)
	}
	var v map[string]string
	if err := json.Unmarshal([]byte(got), &v); err != nil {
		t.Fatalf("stdout is not valid JSON: %v (got %q)", err, stdout)
	}
	if v["version"] == "" {
		t.Fatalf("decoded JSON missing a non-empty \"version\" field: %v", v)
	}
}
