//go:build linux

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/product"
	"golang.org/x/sys/unix"
)

// TestApiOutputIsJSONEvenAtTty is P1 #61: at a terminal `atl api` returns
// the same data as in a pipe, only indented — never a table. A table at the
// terminal and JSON in a pipe would mean the same call yields different
// *data* depending on where it runs (spec §3.3), and `atl api` has no fixed
// column schema to build a table from in the first place.
//
// It needs a real character device: term.IsTerminal reports false for a
// bytes.Buffer and for a regular file, so without a pty the TTY and pipe
// implementations are indistinguishable here.
func TestApiOutputIsJSONEvenAtTty(t *testing.T) {
	master, slave, err := openAPIPTY()
	if err != nil {
		t.Skipf("no pty available: %v", err)
	}
	defer master.Close()
	defer slave.Close()

	// The pager is enabled at a TTY (spec §3.3); point it at cat so the
	// test exercises that path instead of hanging in less.
	t.Setenv("PAGER", "cat")

	const payload = `{"accountId":"a","displayName":"Ada"}`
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

	// Drain the master end concurrently: a small write would fit the pty
	// buffer, but reading in the background keeps the test from depending
	// on that.
	read := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		io.Copy(&buf, master)
		read <- buf.String()
	}()

	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(newAPICommand(resolve))
	root.SetArgs([]string{"api", "jira", "/rest/api/3/myself"})
	root.SetOut(slave)
	root.SetErr(io.Discard)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("api at a tty failed: %v", err)
	}
	slave.Close()
	got := <-read

	// A pty translates \n to \r\n; strip that before parsing.
	got = strings.ReplaceAll(got, "\r\n", "\n")
	if !strings.Contains(got, "\n  \"accountId\"") {
		t.Fatalf("output at a tty should be indented JSON, got %q", got)
	}
	var atTTY, piped map[string]any
	if err := json.Unmarshal([]byte(got), &atTTY); err != nil {
		t.Fatalf("output at a tty is not JSON (a table?): %q", got)
	}
	if err := json.Unmarshal([]byte(payload), &piped); err != nil {
		t.Fatal(err)
	}
	if len(atTTY) != len(piped) || atTTY["accountId"] != piped["accountId"] {
		t.Fatalf("tty output %v differs in data from the piped output %v", atTTY, piped)
	}
}

// openAPIPTY opens a Unix98 pseudo-terminal pair. It duplicates the helper
// in pty_linux_test.go on purpose: that one lives in package cmd_test and
// this test needs package cmd, because the resolver seam it injects
// (newAPICommand) is unexported and exporting it purely for a test would be
// worse than these twenty lines.
func openAPIPTY() (master, slave *os.File, err error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("opening /dev/ptmx: %w", err)
	}
	master = os.NewFile(uintptr(fd), "/dev/ptmx")
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("unlocking pty: %w", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("reading pty number: %w", err)
	}
	path := fmt.Sprintf("/dev/pts/%d", n)
	slaveFd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("opening %s: %w", path, err)
	}
	return master, os.NewFile(uintptr(slaveFd), path), nil
}
