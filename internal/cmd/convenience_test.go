package cmd

// NOTE: no t.Parallel() anywhere in this package (see api_test.go).

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/ufelmann/atlassian-cli/internal/auth"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/product"
)

// execConv runs one of the convenience command trees (jira/confluence/
// bitbucket) against an httptest server, exactly the way execAPI
// (api_test.go) drives `atl api`: through the real cobra RunE, with only
// context resolution replaced by a fake target. workspace, when non-empty,
// becomes the fake target's BitbucketWorkspace.
func execConv(t *testing.T, build func(targetResolver) *cobra.Command, handler http.HandlerFunc, workspace string, args ...string) apiRun {
	t.Helper()
	run := apiRun{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		run.requests = append(run.requests, capturedRequest{
			Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: string(body), Header: r.Header.Clone(),
		})
		handler(w, r)
	}))
	t.Cleanup(srv.Close)

	resolve := func(_ *cobra.Command, _ product.Product) (*apiTarget, error) {
		return &apiTarget{
			ContextName:        "prod-b",
			Site:               "acme.atlassian.net",
			BaseURL:            srv.URL,
			Client:             srv.Client(),
			Auth:               auth.NewAPIToken("me@example.com", "t0ken"),
			Allowlist:          allowAllHosts{},
			BitbucketWorkspace: workspace,
		}, nil
	}

	var out, errOut bytes.Buffer
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(build(resolve))
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(""))

	run.err = root.ExecuteContext(context.Background())
	run.stdout, run.stderr = out.String(), errOut.String()
	run.exit = exitcode.From(run.err)
	return run
}

// execConvWithMux is execConv for a caller that needs a real http.Handler
// (e.g. to read r.Host while building an absolute "next" link, as
// Bitbucket's pagination adapter requires) rather than a HandlerFunc that
// only sees the request.
func execConvWithMux(t *testing.T, build func(targetResolver) *cobra.Command, handler http.Handler, workspace string, args ...string) apiRun {
	t.Helper()
	run := apiRun{}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	resolve := func(_ *cobra.Command, _ product.Product) (*apiTarget, error) {
		return &apiTarget{
			ContextName:        "prod-b",
			Site:               "acme.atlassian.net",
			BaseURL:            srv.URL,
			Client:             srv.Client(),
			Auth:               auth.NewAPIToken("me@example.com", "t0ken"),
			Allowlist:          allowAllHosts{},
			BitbucketWorkspace: workspace,
		}, nil
	}

	var out, errOut bytes.Buffer
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(build(resolve))
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(""))

	run.err = root.ExecuteContext(context.Background())
	run.stdout, run.stderr = out.String(), errOut.String()
	run.exit = exitcode.From(run.err)
	return run
}

// ---------------------------------------------------------------------------
// shared field-extraction helpers
// ---------------------------------------------------------------------------

func TestStrMissingFieldReturnsFallback(t *testing.T) {
	item := map[string]any{"fields": map[string]any{}}
	if got := str(item, "fields.assignee.displayName", "Unassigned"); got != "Unassigned" {
		t.Fatalf("str() = %q, want the fallback", got)
	}
}

func TestStrNestedField(t *testing.T) {
	item := map[string]any{"fields": map[string]any{"status": map[string]any{"name": "Open"}}}
	if got := str(item, "fields.status.name", ""); got != "Open" {
		t.Fatalf("str() = %q, want %q", got, "Open")
	}
}

func TestStringifyTypes(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{nil, ""},
		{"x", "x"},
		{true, "true"},
		{float64(42), "42"},
	}
	for _, c := range cases {
		if got := stringify(c.in); got != c.want {
			t.Fatalf("stringify(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
