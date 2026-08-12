package cmd

// NOTE: no t.Parallel() anywhere in this package (see api_test.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/render"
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
			Auth:               auth.NewAPIToken("me@example.com", "t0ken-fixture"),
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
			Auth:               auth.NewAPIToken("me@example.com", "t0ken-fixture"),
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

// countingResolver wraps a targetResolver with an atomic call counter, so a
// test can assert exactly how many times resolveTarget's equivalent ran
// per invocation (task 11 review, I-4). This is the regression guard for
// the double-resolve bug fixed while wiring the Bitbucket commands: an
// earlier draft resolved the target once to read BitbucketWorkspace and
// again inside runList/runView, which would have re-run the §4.3 probe
// and doubled the §3.5 expiry warnings on every call. Without a counting
// resolver, execConv's fake resolve (which just returns a literal) cannot
// tell one call from two.
func countingResolver(target *apiTarget) (targetResolver, *int32) {
	var calls int32
	return func(_ *cobra.Command, _ product.Product) (*apiTarget, error) {
		atomic.AddInt32(&calls, 1)
		return target, nil
	}, &calls
}

// execConvCounting is execConv for a caller that needs to know exactly how
// many times resolveTarget ran (I-4's regression guard).
func execConvCounting(t *testing.T, build func(targetResolver) *cobra.Command, handler http.HandlerFunc, workspace string, args ...string) (apiRun, int32) {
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

	target := &apiTarget{
		ContextName:        "prod-b",
		Site:               "acme.atlassian.net",
		BaseURL:            srv.URL,
		Client:             srv.Client(),
		Auth:               auth.NewAPIToken("me@example.com", "t0ken-fixture"),
		Allowlist:          allowAllHosts{},
		BitbucketWorkspace: workspace,
	}
	resolve, calls := countingResolver(target)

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
	return run, atomic.LoadInt32(calls)
}

// assertSameRequest compares two captured requests for the spec §4.1
// same-request invariant across everything buildRequest decides, not just
// the body (task 11 review, I-5): method, path, the query string
// (parameter-order independent), the JSON-normalised body, and every
// header. A convenience command that hand-rolled its URL, dropped
// Accept: application/json or skipped Auth.Apply would fail this even if
// its body happened to match.
func assertSameRequest(t *testing.T, want, got capturedRequest) {
	t.Helper()
	if want.Method != got.Method {
		t.Fatalf("method = %s, want %s", got.Method, want.Method)
	}
	if want.Path != got.Path {
		t.Fatalf("path = %s, want %s", got.Path, want.Path)
	}
	wq, err := url.ParseQuery(want.Query)
	if err != nil {
		t.Fatalf("parsing want query %q: %v", want.Query, err)
	}
	gq, err := url.ParseQuery(got.Query)
	if err != nil {
		t.Fatalf("parsing got query %q: %v", got.Query, err)
	}
	if wq.Encode() != gq.Encode() {
		t.Fatalf("query = %s, want %s", got.Query, want.Query)
	}
	if normalizeBody(t, want.Body) != normalizeBody(t, got.Body) {
		t.Fatalf("body = %s, want %s", got.Body, want.Body)
	}
	if !reflect.DeepEqual(canonicalHeaders(want.Header), canonicalHeaders(got.Header)) {
		t.Fatalf("headers = %v, want %v", canonicalHeaders(got.Header), canonicalHeaders(want.Header))
	}
}

// normalizeBody re-marshals a JSON body so key order (which encoding/json
// always sorts on marshal, regardless of insertion order) cannot cause a
// spurious mismatch; a non-JSON or empty body is compared verbatim.
func normalizeBody(t *testing.T, body string) string {
	t.Helper()
	if strings.TrimSpace(body) == "" {
		return ""
	}
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return body
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("re-marshalling body %q: %v", body, err)
	}
	return string(out)
}

// canonicalHeaders drops nothing but returns a plain map[string][]string
// (http.Header already canonicalises key case) so reflect.DeepEqual gives
// a readable diff on failure.
func canonicalHeaders(h http.Header) map[string][]string { return map[string][]string(h) }

// ---------------------------------------------------------------------------
// renderList/renderView unit coverage (task 11 review, I-1)
// ---------------------------------------------------------------------------

func TestRenderListJSONModeIsUnaffectedByColumns(t *testing.T) {
	spec := listSpec{product: "jira", columns: []string{"KEY"}, row: func(map[string]any) []string { return nil }}
	var out bytes.Buffer
	body := []byte(`[{"key":"A-1"}]`)
	if err := renderList(&out, body, spec, render.Options{StdoutIsTTY: false}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != `[{"key":"A-1"}]` {
		t.Fatalf("JSON-mode output = %q, want the body passed through unchanged", out.String())
	}
}

func TestRenderListTableModeUsesSpecColumnsAndRows(t *testing.T) {
	spec := listSpec{
		product: "jira",
		columns: []string{"KEY", "SUMMARY"},
		row: func(item map[string]any) []string {
			return []string{str(item, "key", ""), str(item, "fields.summary", "")}
		},
	}
	body := []byte(`[{"key":"A-1","fields":{"summary":"fix it"}},{"key":"A-2","fields":{"summary":"also fix it"}}]`)
	var out bytes.Buffer
	if err := renderList(&out, body, spec, render.Options{StdoutIsTTY: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"KEY", "SUMMARY", "A-1", "fix it", "A-2", "also fix it"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("table output %q missing %q", out.String(), want)
		}
	}
}

func TestRenderListEmptyHarvestAtTTYPrintsHeaderOnly(t *testing.T) {
	// The buffer can legitimately be empty: api.Paginate's emitter never
	// opens its bracket if the very first request fails outright, and
	// runList must still render something sane rather than a JSON parse
	// error (task 11 review, I-3's flush requirement).
	spec := listSpec{product: "jira", columns: []string{"KEY"}, row: func(map[string]any) []string { return []string{"unused"} }}
	var out bytes.Buffer
	if err := renderList(&out, nil, spec, render.Options{StdoutIsTTY: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "KEY") {
		t.Fatalf("empty-harvest table output = %q, want at least the header", out.String())
	}
}

func TestRenderViewTableModeUsesSpecPairs(t *testing.T) {
	spec := viewSpec{product: "jira", pairs: jiraIssuePairs}
	body := []byte(`{"key":"A-1","fields":{"summary":"fix it","status":{"name":"Open"}}}`)
	var out bytes.Buffer
	if err := renderView(&out, body, spec, render.Options{StdoutIsTTY: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"FIELD", "VALUE", "Key", "A-1", "Summary", "fix it", "Status", "Open"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("view table output %q missing %q", out.String(), want)
		}
	}
}

func TestRenderViewJSONModePassesBodyThrough(t *testing.T) {
	spec := viewSpec{product: "jira", pairs: jiraIssuePairs}
	var out bytes.Buffer
	body := []byte(`{"key":"A-1"}`)
	if err := renderView(&out, body, spec, render.Options{StdoutIsTTY: false}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != `{"key":"A-1"}` {
		t.Fatalf("JSON-mode output = %q", out.String())
	}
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
