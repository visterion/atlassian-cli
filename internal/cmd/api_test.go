package cmd

// NOTE: no t.Parallel() anywhere in this package — a test here replaces the
// process-global os.Stdout to exercise TTY detection (see version_test.go
// and api_pty_linux_test.go), which is not safe alongside parallel tests.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

type allowAllHosts struct{}

func (allowAllHosts) Allows(string) bool { return true }

type capturedRequest struct {
	Method string
	Path   string
	Query  string
	Body   string
	Header http.Header
}

type apiRun struct {
	stdout   string
	stderr   string
	err      error
	exit     exitcode.Code
	requests []capturedRequest
}

// execAPI runs `atl api ...` against an httptest server, with the context
// resolution replaced by a fake: the point of these tests is the command's
// own behaviour — flag semantics, the target-site line, output shape — not
// the config file underneath it.
func execAPI(t *testing.T, handler http.HandlerFunc, args ...string) apiRun {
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
			ContextName: "prod-b",
			Site:        "acme.atlassian.net",
			BaseURL:     srv.URL,
			Client:      srv.Client(),
			Auth:        auth.NewAPIToken("me@example.com", "t0ken-fixture"),
			Allowlist:   allowAllHosts{},
		}, nil
	}

	var out, errOut bytes.Buffer
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(newAPICommand(resolve))
	root.SetArgs(append([]string{"api"}, args...))
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(""))

	run.err = root.ExecuteContext(context.Background())
	run.stdout, run.stderr = out.String(), errOut.String()
	run.exit = exitcode.From(run.err)
	return run
}

func jsonOK(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}
}

// ---------------------------------------------------------------------------
// gh flag semantics
// ---------------------------------------------------------------------------

func TestApiFlagsMatchGhSemantics(t *testing.T) {
	// -F is typed, -f is a string. The request body is the only place this
	// is observable, which is why the test reads it back off the wire.
	r := execAPI(t, jsonOK(`{"ok":true}`), "jira", "/rest/api/3/search/jql", "-F", "maxResults=50", "-f", "jql=project = ABC")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if len(r.requests) != 1 {
		t.Fatalf("made %d requests", len(r.requests))
	}
	if got := r.requests[0].Body; got != `{"jql":"project = ABC","maxResults":50}` {
		t.Fatalf("body = %s, want maxResults as a number and jql as a string", got)
	}
}

func TestApiFlagsArraySyntax(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/rest/api/3/search/jql",
		"-F", "fields[]=summary", "-F", "fields[]=status", "-F", "fields[]=assignee")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if got := r.requests[0].Body; got != `{"fields":["summary","status","assignee"]}` {
		t.Fatalf("body = %s", got)
	}
}

func TestApiFieldsBecomeQueryStringForExplicitGet(t *testing.T) {
	// gh's escape hatch: -X GET sends the parameters as a query string
	// rather than a body.
	r := execAPI(t, jsonOK(`{}`), "jira", "/rest/api/3/search/jql", "-X", "GET", "-F", "maxResults=50")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if got := r.requests[0]; got.Method != http.MethodGet || got.Query != "maxResults=50" || got.Body != "" {
		t.Fatalf("request = %+v, want GET with maxResults=50 in the query and no body", got)
	}
}

func TestApiInvalidFieldIsUsageError(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/x", "-F", "noequalssign")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if len(r.requests) != 0 {
		t.Fatal("a malformed field must be caught before the request")
	}
}

// ---------------------------------------------------------------------------
// the target-site line hangs on the effective method
// ---------------------------------------------------------------------------

const targetLine = `→ context "prod-b" · site acme.atlassian.net`

func TestApiCommandMutatingMethodPrintsTargetSite(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/rest/api/3/issue", "-X", "POST", "--input", "-")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if !strings.Contains(r.stderr, targetLine) {
		t.Fatalf("stderr = %q, want the target-site line", r.stderr)
	}
	if strings.Contains(r.stdout, "→") {
		t.Fatal("the target-site line must go to stderr, never stdout")
	}
}

func TestApiCommandImplicitPostViaDashFPrintsTargetSite(t *testing.T) {
	// -F without -X is a POST, exactly as in gh. A target-site line keyed on
	// the -X flag rather than on the effective method would miss this — and
	// this is the call that creates an issue in the wrong instance.
	r := execAPI(t, jsonOK(`{}`), "jira", "/rest/api/3/issue", "-F", "summary=hi")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if r.requests[0].Method != http.MethodPost {
		t.Fatalf("method = %s, want POST", r.requests[0].Method)
	}
	if !strings.Contains(r.stderr, targetLine) {
		t.Fatalf("stderr = %q, want the target-site line for the implicit POST", r.stderr)
	}
}

func TestApiCommandReadOnlyGetDoesNotPrintTargetSite(t *testing.T) {
	// The isolation half: without this, a line printed unconditionally
	// would satisfy both tests above and the rule would be untested.
	r := execAPI(t, jsonOK(`{}`), "jira", "/rest/api/3/myself")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if strings.Contains(r.stderr, "→") {
		t.Fatalf("a read-only GET must not print the target-site line: %q", r.stderr)
	}
}

// ---------------------------------------------------------------------------
// flag combinations
// ---------------------------------------------------------------------------

func TestApiFlagsSlurpWithoutPaginateIsUsageError(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/x", "--slurp")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if len(r.requests) != 0 {
		t.Fatal("a usage error must be caught before the request")
	}
}

func TestApiPaginateWithIncludeIsUsageError(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/x", "--paginate", "-i")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if len(r.requests) != 0 {
		t.Fatal("a usage error must be caught before the request")
	}
}

func TestApiUsageErrorsDoNotDependOnBeingLoggedIn(t *testing.T) {
	// The rule under test is the ordering: flag validation runs before
	// context resolution, so `atl api --slurp` reports the flag mistake
	// rather than an authentication failure.
	failing := func(_ *cobra.Command, _ product.Product) (*apiTarget, error) {
		return nil, exitcode.NewAuth(errNotLoggedIn{})
	}
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(newAPICommand(failing))
	root.SetArgs([]string{"api", "jira", "/x", "--slurp"})
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	err := root.ExecuteContext(context.Background())
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1 (usage), not 4 (auth): %v", exitcode.From(err), err)
	}
}

type errNotLoggedIn struct{}

func (errNotLoggedIn) Error() string { return "not logged in" }

func TestApiUnknownProductIsUsageError(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "gitlab", "/x")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
}

// ---------------------------------------------------------------------------
// output
// ---------------------------------------------------------------------------

func TestApiOutputIsCompactJSONWhenPiped(t *testing.T) {
	r := execAPI(t, jsonOK("{\n  \"accountId\": \"a\"\n}"), "jira", "/rest/api/3/myself")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if strings.TrimSpace(r.stdout) != `{"accountId":"a"}` {
		t.Fatalf("stdout = %q, want compact JSON in a pipe", r.stdout)
	}
}

func TestApiIncludePrintsStatusAndHeaders(t *testing.T) {
	r := execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Custom", "yes")
		io.WriteString(w, `{"a":1}`)
	}, "jira", "/x", "-i")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if !strings.Contains(r.stdout, "200 OK") || !strings.Contains(r.stdout, "X-Custom: yes") {
		t.Fatalf("stdout = %q, want the status line and headers", r.stdout)
	}
}

func TestApiJqFiltersTheResponse(t *testing.T) {
	r := execAPI(t, jsonOK(`{"values":[{"key":"A"},{"key":"B"}]}`), "jira", "/x", "--jq", ".values[].key")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if strings.TrimSpace(r.stdout) != "\"A\"\n\"B\"" {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

func TestApiTemplateFormatsTheResponse(t *testing.T) {
	r := execAPI(t, jsonOK(`{"values":[{"key":"A"},{"key":"B"}]}`), "jira", "/x", "--template", "{{range .values}}{{.key}},{{end}}")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if strings.TrimSpace(r.stdout) != "A,B," {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

func TestApiErrorStatusMapsToExitCode(t *testing.T) {
	cases := []struct {
		status int
		want   exitcode.Code
	}{
		{http.StatusUnauthorized, exitcode.Auth},
		{http.StatusForbidden, exitcode.Auth},
		{http.StatusNotFound, exitcode.Error},
	}
	for _, c := range cases {
		r := execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(c.status)
			io.WriteString(w, `{"errorMessages":["nope"]}`)
		}, "jira", "/x")
		if r.exit != c.want {
			t.Errorf("HTTP %d -> exit %d, want %d", c.status, r.exit, c.want)
		}
		if r.stdout != "" {
			t.Errorf("HTTP %d wrote %q to stdout", c.status, r.stdout)
		}
	}
}

// ---------------------------------------------------------------------------
// pagination through the command
// ---------------------------------------------------------------------------

func TestApiPaginateMergesItems(t *testing.T) {
	page := 0
	r := execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		defer func() { page++ }()
		if page == 0 {
			io.WriteString(w, `{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`)
			return
		}
		io.WriteString(w, `{"issues":[{"n":2}],"isLast":true}`)
	}, "jira", "/rest/api/3/search/jql", "--paginate")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &items); err != nil {
		t.Fatalf("stdout is not a JSON array: %q", r.stdout)
	}
	if len(items) != 2 {
		t.Fatalf("items = %q", r.stdout)
	}
}

func TestApiPaginateWithJqBuffersAndFilters(t *testing.T) {
	page := 0
	r := execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		defer func() { page++ }()
		if page == 0 {
			io.WriteString(w, `{"results":[{"key":"A"}],"_links":{"next":"/x?cursor=2"}}`)
			return
		}
		io.WriteString(w, `{"results":[{"key":"B"}]}`)
	}, "confluence", "/wiki/api/v2/spaces", "--paginate", "--jq", ".[].key")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if strings.TrimSpace(r.stdout) != "\"A\"\n\"B\"" {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

func TestApiPaginateSlurpEmitsPageObjects(t *testing.T) {
	page := 0
	r := execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		defer func() { page++ }()
		if page == 0 {
			io.WriteString(w, `{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`)
			return
		}
		io.WriteString(w, `{"issues":[{"n":2}],"isLast":true}`)
	}, "jira", "/x", "--paginate", "--slurp")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if !strings.Contains(r.stdout, `"nextPageToken"`) {
		t.Fatalf("slurp must emit whole page objects: %q", r.stdout)
	}
}

func TestApiMaxPagesExplicitTruncatesWithExitZero(t *testing.T) {
	r := execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`)
	}, "jira", "/x", "--paginate", "--max-pages", "1")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if !strings.Contains(r.stderr, "truncated") {
		t.Fatalf("stderr = %q, want a truncation notice", r.stderr)
	}
}

func TestApiMaxPagesWithoutPaginateIsUsageError(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/x", "--max-pages", "5")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
}

func TestApiAuthorizationHeaderIsSent(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/x")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if got := r.requests[0].Header.Get("Authorization"); !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("Authorization = %q, want Basic auth from the resolved credential", got)
	}
	if !strings.Contains(r.stdout, "{}") && strings.Contains(r.stdout, "t0ken-fixture") {
		t.Fatal("the token must never reach stdout")
	}
}

func newTestRequest(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func decodeBasic(t *testing.T, header string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
	if err != nil {
		t.Fatalf("Authorization %q is not Basic auth: %v", header, err)
	}
	return string(raw)
}

func TestApiInputFromFileBecomesTheBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "body.json")
	if err := os.WriteFile(path, []byte(`{"from":"file"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := execAPI(t, jsonOK(`{}`), "jira", "/x", "--input", path)
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if r.requests[0].Body != `{"from":"file"}` || r.requests[0].Method != http.MethodPost {
		t.Fatalf("request = %+v, want the file contents POSTed", r.requests[0])
	}
}

func TestApiInputWithFieldsIsUsageError(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/x", "--input", "-", "-F", "a=1")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1: the body would have two sources", r.exit)
	}
}

func TestApiCustomHeaderIsSent(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/x", "-H", "X-Force: yes")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if got := r.requests[0].Header.Get("X-Force"); got != "yes" {
		t.Fatalf("X-Force = %q", got)
	}
}

func TestApiNonJSONSuccessBodyIsPassedThroughUnchanged(t *testing.T) {
	r := execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		io.WriteString(w, "a,b\n1,2\n")
	}, "jira", "/x")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if r.stdout != "a,b\n1,2\n" {
		t.Fatalf("stdout = %q, want the body untouched", r.stdout)
	}
}

// TestApiIncludeRedactsReflectedCredentials is final review I-2. `atl api
// -i` wrote resp.Header straight to stdout, so a server or proxy that
// reflects the Authorization header put the credential on the terminal of
// the very tool whose headline promise is that no command hands the token
// over (spec §4.7). The response body was untouched for the same reason.
//
// Both are asserted through the *wire form*: base64(email + ":" + token) is
// what a reflection actually contains, and it is the form the encoding bug
// in I-1 left unregistered.
func TestApiIncludeRedactsReflectedCredentials(t *testing.T) {
	blob := base64.StdEncoding.EncodeToString([]byte("me@example.com:t0ken"))
	reflect := func(w http.ResponseWriter, r *http.Request) {
		seen := r.Header.Get("Authorization")
		w.Header().Set("X-Echoed-Auth", seen)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true,"seen":"`+seen+`"}`)
	}

	run := execAPI(t, reflect, "jira", "/x", "-i")
	if run.err != nil {
		t.Fatal(run.err)
	}
	if strings.Contains(run.stdout, blob) {
		t.Fatalf("the reflected credential reached stdout:\n%s", run.stdout)
	}
	if !strings.Contains(run.stdout, "X-Echoed-Auth: Basic [REDACTED]") {
		t.Fatalf("the reflected header must be printed masked, not dropped:\n%s", run.stdout)
	}
	if !strings.Contains(run.stdout, `"seen":"Basic [REDACTED]"`) {
		t.Fatalf("the response body must be masked too, and must stay valid JSON:\n%s", run.stdout)
	}

	// An Authorization header reflected verbatim, carrying a credential
	// atl never saw and therefore never registered -- an upstream proxy's
	// own, say. Nothing but the header pattern can catch this one, which is
	// what keeps the per-header Redact in writeStatusAndHeaders from being
	// a second copy of what the output writer already does.
	const foreign = "Basic dW5rbm93bjpjcmVkZW50aWFs"
	run = execAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Authorization", foreign)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}, "jira", "/x", "-i")
	if run.err != nil {
		t.Fatal(run.err)
	}
	if strings.Contains(run.stdout, foreign) {
		t.Fatalf("an Authorization header atl never registered reached stdout:\n%s", run.stdout)
	}

	// The same reflection with a jq filter selecting it: the filter output
	// is a different write path and would otherwise be a hole of its own.
	run = execAPI(t, reflect, "jira", "/x", "--jq", ".seen")
	if run.err != nil {
		t.Fatal(run.err)
	}
	if strings.Contains(run.stdout, blob) {
		t.Fatalf("the credential reached stdout through --jq:\n%s", run.stdout)
	}
}
