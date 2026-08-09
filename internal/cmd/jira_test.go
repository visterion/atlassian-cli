package cmd

import (
	"bytes"
	"context"
	"encoding/json"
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
// api.Fields seam, so this pins that the convenience command's body has
// the same shape (typed maxResults, typed/array fields, string jql) `atl
// api` produces for the equivalent call.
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

	var apiBody, convBody map[string]any
	if err := json.Unmarshal([]byte(r.requests[0].Body), &apiBody); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(c.requests[0].Body), &convBody); err != nil {
		t.Fatal(err)
	}
	apiJSON, _ := json.Marshal(apiBody)
	convJSON, _ := json.Marshal(convBody)
	if string(apiJSON) != string(convJSON) {
		t.Fatalf("bodies differ:\n  atl api:  %s\n  atl jira: %s", apiJSON, convJSON)
	}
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

func TestJiraIssueListEmptyResultIsExit0(t *testing.T) {
	r := execConv(t, newJiraCommand, jsonOK(`{"issues":[],"isLast":true}`), "", "jira", "issue", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if strings.TrimSpace(r.stdout) != "[]" {
		t.Fatalf("stdout = %q, want an empty JSON array", r.stdout)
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
			Client: srv.Client(), Auth: auth.NewAPIToken("me@example.com", "t0ken"), Allowlist: allowAllHosts{},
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
