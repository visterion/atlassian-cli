package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// TestJiraIssueListSendsExplicitFieldSet pins the behaviour the task calls
// out explicitly: /rest/api/3/search/jql may return only ids without a
// field list (V-7, spec §9), so `atl jira issue list` must always send one
// rather than relying on the endpoint's default.
func TestJiraIssueListSendsExplicitFieldSet(t *testing.T) {
	r := execConv(t, newJiraCommand, jsonOK(`{"issues":[],"isLast":true}`), "", "jira", "issue", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if len(r.requests) != 1 {
		t.Fatalf("made %d requests, want 1", len(r.requests))
	}
	req := r.requests[0]
	if req.Method != http.MethodPost || req.Path != "/rest/api/3/search/jql" {
		t.Fatalf("request = %s %s, want POST /rest/api/3/search/jql", req.Method, req.Path)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(req.Body), &body); err != nil {
		t.Fatalf("body is not JSON: %s", req.Body)
	}
	fields, ok := body["fields"].([]any)
	if !ok {
		t.Fatalf("body has no fields array: %s", req.Body)
	}
	got := map[string]bool{}
	for _, f := range fields {
		got[f.(string)] = true
	}
	for _, want := range []string{"summary", "status", "assignee", "updated"} {
		if !got[want] {
			t.Fatalf("fields = %v, missing %q", fields, want)
		}
	}
	if _, ok := body["jql"]; !ok {
		t.Fatalf("body has no jql key: %s", req.Body)
	}
	if _, ok := body["maxResults"]; !ok {
		t.Fatalf("body has no maxResults key: %s", req.Body)
	}
}

// TestJiraIssueListBuildsSameRequestAsApi is the invariant from spec §4.1
// and the task instructions made explicit: `atl jira issue list` must
// build exactly what `atl api jira -X POST /rest/api/3/search/jql …`
// builds. Both commands are driven through the same buildRequest/
// api.Fields seam, so this compares the *entire* captured request — method,
// path, query, JSON-normalised body and every header — not just the body
// (task 11 review, I-5: a body-only comparison would still pass a command
// that hand-rolled its URL, dropped Accept: application/json, or skipped
// Auth.Apply).
func TestJiraIssueListBuildsSameRequestAsApi(t *testing.T) {
	r := execAPI(t, jsonOK(`{}`), "jira", "/rest/api/3/search/jql",
		"-F", "jql=order by updated DESC", "-F", "maxResults=50",
		"-F", "fields[]=summary", "-F", "fields[]=status", "-F", "fields[]=assignee", "-F", "fields[]=updated")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}

	c := execConv(t, newJiraCommand, jsonOK(`{"issues":[],"isLast":true}`), "", "jira", "issue", "list")
	if c.err != nil {
		t.Fatalf("exit %d: %v", c.exit, c.err)
	}

	assertSameRequest(t, r.requests[0], c.requests[0])
}

// TestJiraIssueListPaginatesThroughApiPaginate proves the list command
// goes through the real api.Paginate cursor adapter (spec §5) rather than
// harvesting only the first page: two pages, joined by nextPageToken in
// the POST body, must both be fetched and both issues must appear on
// stdout.
func TestJiraIssueListPaginatesThroughApiPaginate(t *testing.T) {
	page := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		page++
		w.Header().Set("Content-Type", "application/json")
		if page == 1 {
			w.Write([]byte(`{"issues":[{"key":"A-1","fields":{"summary":"first"}}],"isLast":false,"nextPageToken":"tok-2"}`))
			return
		}
		w.Write([]byte(`{"issues":[{"key":"A-2","fields":{"summary":"second"}}],"isLast":true}`))
	}
	r := execConv(t, newJiraCommand, handler, "", "jira", "issue", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if len(r.requests) != 2 {
		t.Fatalf("made %d requests, want 2 (one per page)", len(r.requests))
	}
	if !strings.Contains(r.requests[1].Body, "tok-2") {
		t.Fatalf("second request body = %s, want the cursor in the POST body (spec §5)", r.requests[1].Body)
	}
	if !strings.Contains(r.stdout, `"A-1"`) || !strings.Contains(r.stdout, `"A-2"`) {
		t.Fatalf("stdout = %s, want both pages' issues merged", r.stdout)
	}
}

// TestJiraIssueListDefaultPageLimitFlushesHarvestAndDoesNotMentionMissingFlag
// guards I-3 (task 11 review): the default page-limit error from
// internal/api.Paginate names --max-pages, a flag `atl jira issue list`
// does not have, and runList used to drop the buffered harvest on any
// paginate error rather than rendering it — making the error's own claim
// that "the items fetched so far are on stdout" false for this command.
// This drives api.DefaultMaxPages (100) pages of one issue each so the
// limit is hit with a further page still pending.
func TestJiraIssueListDefaultPageLimitFlushesHarvestAndDoesNotMentionMissingFlag(t *testing.T) {
	page := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		page++
		w.Header().Set("Content-Type", "application/json")
		// Every token must be distinct so the loop guard (a separate
		// termination path, spec §5) never fires before the page limit
		// does — this test is specifically about the limit path.
		body := fmt.Sprintf(`{"issues":[{"key":"A-%d","fields":{}}],"isLast":false,"nextPageToken":"tok-%d"}`, page, page)
		io.WriteString(w, body)
	}
	r := execConv(t, newJiraCommand, handler, "", "jira", "issue", "list")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	// The old, generic api.Paginate message ("pass --max-pages to raise
	// it") implies this command itself has that flag — it does not.
	if strings.Contains(r.err.Error(), "pass --max-pages to raise it") {
		t.Fatalf("error = %v, wants the generic message replaced (this command has no --max-pages flag)", r.err)
	}
	if !strings.Contains(r.err.Error(), "no --max-pages flag") {
		t.Fatalf("error = %v, want it to say plainly that this command has no --max-pages flag", r.err)
	}
	if !strings.Contains(r.err.Error(), "atl api jira") {
		t.Fatalf("error = %v, want it to point at the atl api escape hatch, which does take --max-pages", r.err)
	}
	// The claim that results are "shown above" must actually be true: with
	// stdout piped (as it is in this harness), that means the merged JSON
	// array of the harvested issues, not an empty buffer.
	if !strings.Contains(r.stdout, `"A-`) {
		t.Fatalf("stdout = %q, want the harvested issues actually flushed before the error", r.stdout)
	}
}

func TestJiraIssueListEmptyResultIsExit0(t *testing.T) {
	r := execConv(t, newJiraCommand, jsonOK(`{"issues":[],"isLast":true}`), "", "jira", "issue", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if strings.TrimSpace(r.stdout) != "[]" {
		t.Fatalf("stdout = %q, want an empty JSON array", r.stdout)
	}
}

// TestJiraIssueListUnauthorizedIsExit4 pins spec §3.4's "401/403 decide
// first" rule through a convenience command specifically (task 11 review,
// minor): every other exit-4 check in this package exercises the
// no-context-configured path (target resolution failing before any
// request), not a 401 response from the server itself reaching
// api.NormalizeError.
func TestJiraIssueListUnauthorizedIsExit4(t *testing.T) {
	handler := func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}
	r := execConv(t, newJiraCommand, handler, "", "jira", "issue", "list")
	if r.exit != exitcode.Auth {
		t.Fatalf("exit %d, want %d (auth)", r.exit, exitcode.Auth)
	}
}

func TestJiraIssueListErrorIsNormalized(t *testing.T) {
	handler := func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"errorMessages":["the jql is invalid"],"errors":{}}`))
	}
	r := execConv(t, newJiraCommand, handler, "", "jira", "issue", "list")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if !strings.Contains(r.err.Error(), "the jql is invalid") {
		t.Fatalf("error = %v, want the Jira error message surfaced", r.err)
	}
}

func TestJiraIssueRowMapping(t *testing.T) {
	item := map[string]any{
		"key": "A-1",
		"fields": map[string]any{
			"summary": "fix the bug",
			"status":  map[string]any{"name": "In Progress"},
			"updated": "2026-08-01T00:00:00.000+0000",
		},
	}
	row := jiraIssueRow(item)
	want := []string{"A-1", "fix the bug", "In Progress", "Unassigned", "2026-08-01T00:00:00.000+0000"}
	if len(row) != len(want) {
		t.Fatalf("row = %v, want %v", row, want)
	}
	for i := range want {
		if row[i] != want[i] {
			t.Fatalf("row[%d] = %q, want %q (row=%v)", i, row[i], want[i], row)
		}
	}
}

func TestJiraIssueRowMappingWithAssignee(t *testing.T) {
	item := map[string]any{
		"key": "A-1",
		"fields": map[string]any{
			"assignee": map[string]any{"displayName": "Ada Lovelace"},
		},
	}
	row := jiraIssueRow(item)
	if row[3] != "Ada Lovelace" {
		t.Fatalf("assignee = %q, want %q", row[3], "Ada Lovelace")
	}
}

// ---------------------------------------------------------------------------
// issue view
// ---------------------------------------------------------------------------

func TestJiraIssueViewRequest(t *testing.T) {
	r := execConv(t, newJiraCommand, jsonOK(`{"key":"A-1","fields":{"summary":"hi"}}`), "", "jira", "issue", "view", "A-1")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if len(r.requests) != 1 {
		t.Fatalf("made %d requests, want 1", len(r.requests))
	}
	req := r.requests[0]
	if req.Method != http.MethodGet || req.Path != "/rest/api/3/issue/A-1" {
		t.Fatalf("request = %s %s, want GET /rest/api/3/issue/A-1", req.Method, req.Path)
	}
}

// TestJiraIssueViewEscapesKey checks the escaped wire form directly:
// net/http's r.URL.Path is the *decoded* path (A%2F1 and A/1 look
// identical there), so the only place the escaping is observable is the
// raw request line.
func TestJiraIssueViewEscapesKey(t *testing.T) {
	var rawPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rawPath = req.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	t.Cleanup(srv.Close)

	resolve := func(_ *cobra.Command, _ product.Product) (*apiTarget, error) {
		return &apiTarget{
			ContextName: "prod-b", Site: "acme.atlassian.net", BaseURL: srv.URL,
			Client: srv.Client(), Auth: auth.NewAPIToken("me@example.com", "t0ken-fixture"), Allowlist: allowAllHosts{},
		}, nil
	}
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(newJiraCommand(resolve))
	root.SetArgs([]string{"jira", "issue", "view", "A/1"})
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("exit: %v", err)
	}
	if rawPath != "/rest/api/3/issue/A%2F1" {
		t.Fatalf("escaped path = %s, want the slash escaped", rawPath)
	}
}

func TestJiraIssueViewNotFoundIsError(t *testing.T) {
	handler := func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"errorMessages":["Issue does not exist"],"errors":{}}`))
	}
	r := execConv(t, newJiraCommand, handler, "", "jira", "issue", "view", "MISSING-1")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
}

func TestJiraIssuePairsMapping(t *testing.T) {
	item := map[string]any{
		"key": "A-1",
		"fields": map[string]any{
			"summary":  "fix the bug",
			"status":   map[string]any{"name": "Open"},
			"reporter": map[string]any{"displayName": "Grace Hopper"},
			"priority": map[string]any{"name": "High"},
			"created":  "2026-01-01",
			"updated":  "2026-08-01",
		},
	}
	pairs := jiraIssuePairs(item)
	want := map[string]string{
		"Key": "A-1", "Summary": "fix the bug", "Status": "Open",
		"Assignee": "Unassigned", "Reporter": "Grace Hopper", "Priority": "High",
		"Created": "2026-01-01", "Updated": "2026-08-01",
	}
	got := map[string]string{}
	for _, p := range pairs {
		got[p[0]] = p[1]
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("pairs[%q] = %q, want %q (pairs=%v)", k, got[k], v, pairs)
		}
	}
}
