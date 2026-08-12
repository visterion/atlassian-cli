//go:build linux

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/product"
)

// ansiEscape strips the bold/reset sequences render.Table's header
// colouring adds at a TTY (spec §3.3), so the JSON-shape check below isn't
// confused by the literal "[" inside "\x1b[1m".
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;]*m")

// TestJiraIssueListRendersTableAtRealTTY guards I-1 (task 11 review): every
// previous test in this package writes cobra's output into a bytes.Buffer,
// which render.AsFile turns into a nil *os.File and DetectOptions then
// reports as "not a terminal" — so opts.UseJSON() was always true and the
// render.Table call in renderList (spec §3.3's other half) went completely
// unexercised. Reducing `atl jira issue list`'s column set to a single
// "KEY" (jira.go) left the whole suite green before this test existed.
//
// This drives the real, production-built newJiraIssueListCommand (the
// actual listSpec with its actual columns/row function, not a hand-built
// stand-in) through a genuine pty, reusing the openAPIPTY helper
// TestApiOutputIsJSONEvenAtTty already established for exactly this
// problem (term.IsTerminal needs a real character device).
func TestJiraIssueListRendersTableAtRealTTY(t *testing.T) {
	master, slave, err := openAPIPTY()
	if err != nil {
		t.Skipf("no pty available: %v", err)
	}
	defer master.Close()
	defer slave.Close()

	t.Setenv("PAGER", "cat")

	const payload = `{"issues":[{"key":"A-1","fields":{"summary":"fix the bug","status":{"name":"Open"},"updated":"2026-08-01"}}],"isLast":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, payload)
	}))
	defer srv.Close()

	resolve := func(_ *cobra.Command, _ product.Product) (*apiTarget, error) {
		return &apiTarget{
			ContextName: "prod-b", Site: "acme.atlassian.net", BaseURL: srv.URL,
			Client: srv.Client(), Auth: auth.NewAPIToken("me@example.com", "t0ken-fixture"),
			Allowlist: allowAllHosts{},
		}, nil
	}

	read := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		io.Copy(&buf, master)
		read <- buf.String()
	}()

	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(newJiraCommand(resolve))
	root.SetArgs([]string{"jira", "issue", "list"})
	root.SetOut(slave)
	root.SetErr(io.Discard)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("jira issue list at a tty failed: %v", err)
	}
	slave.Close()
	got := strings.ReplaceAll(<-read, "\r\n", "\n")

	// It must be a table (the real production columns), not JSON: this is
	// exactly the check a column-count mutation in jira.go's listSpec
	// literal would fail, since the header row comes straight from that
	// literal.
	if plain := ansiEscape.ReplaceAllString(got, ""); json.Valid([]byte(strings.TrimSpace(plain))) {
		t.Fatalf("output at a tty should be a table, not valid JSON: %q", got)
	}
	for _, want := range []string{"KEY", "SUMMARY", "STATUS", "ASSIGNEE", "UPDATED"} {
		if !strings.Contains(got, want) {
			t.Fatalf("table header missing %q, got %q", want, got)
		}
	}
	for _, want := range []string{"A-1", "fix the bug", "Open", "Unassigned", "2026-08-01"} {
		if !strings.Contains(got, want) {
			t.Fatalf("table row missing %q, got %q", want, got)
		}
	}
}
