package cmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// TestConfluencePageListSendsWikiPrefixedPath pins the V-5-affected line
// (confluencePath in confluence.go): the path is always /wiki/api/v2/…,
// the same convention `atl api confluence /wiki/api/v2/spaces` already
// uses (spec §3.2's own example), not a second, divergent guess.
func TestConfluencePageListSendsWikiPrefixedPath(t *testing.T) {
	r := execConv(t, newConfluenceCommand, jsonOK(`{"results":[]}`), "", "confluence", "page", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if len(r.requests) != 1 {
		t.Fatalf("made %d requests, want 1", len(r.requests))
	}
	req := r.requests[0]
	if req.Method != http.MethodGet || req.Path != "/wiki/api/v2/pages" {
		t.Fatalf("request = %s %s, want GET /wiki/api/v2/pages", req.Method, req.Path)
	}
	if !strings.Contains(req.Query, "limit=25") {
		t.Fatalf("query = %s, want limit=25", req.Query)
	}
}

// TestConfluencePageListBuildsSameRequestAsApi is the GET counterpart of
// TestJiraIssueListBuildsSameRequestAsApi (task 11 review, I-5): the spec
// §4.1 invariant needs at least one GET-based command covered too, not
// only Jira's POST. Compares the full captured request.
func TestConfluencePageListBuildsSameRequestAsApi(t *testing.T) {
	r := execAPI(t, jsonOK(`{"results":[]}`), "confluence", "/wiki/api/v2/pages", "-X", "GET", "-F", "limit=25")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}

	c := execConv(t, newConfluenceCommand, jsonOK(`{"results":[]}`), "", "confluence", "page", "list")
	if c.err != nil {
		t.Fatalf("exit %d: %v", c.exit, c.err)
	}

	assertSameRequest(t, r.requests[0], c.requests[0])
}

// TestConfluencePageListPaginatesViaLinkHeader proves the list command
// goes through the real Confluence adapter (spec §5, adapter 3: results +
// Link header rel="next"), not a first-page-only shortcut.
func TestConfluencePageListPaginatesViaLinkHeader(t *testing.T) {
	page := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		page++
		w.Header().Set("Content-Type", "application/json")
		if page == 1 {
			w.Header().Set("Link", `</wiki/api/v2/pages?cursor=next-1>; rel="next"`)
			w.Write([]byte(`{"results":[{"id":"1","title":"first"}]}`))
			return
		}
		w.Write([]byte(`{"results":[{"id":"2","title":"second"}]}`))
	}
	r := execConv(t, newConfluenceCommand, handler, "", "confluence", "page", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if len(r.requests) != 2 {
		t.Fatalf("made %d requests, want 2", len(r.requests))
	}
	if !strings.Contains(r.requests[1].Query, "cursor=next-1") {
		t.Fatalf("second request query = %s, want the cursor", r.requests[1].Query)
	}
	if !strings.Contains(r.stdout, `"1"`) || !strings.Contains(r.stdout, `"2"`) {
		t.Fatalf("stdout = %s, want both pages merged", r.stdout)
	}
}

func TestConfluencePageListErrorIsNormalized(t *testing.T) {
	handler := func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"errors":[{"status":404,"code":"NOT_FOUND","title":"not found"}]}`))
	}
	r := execConv(t, newConfluenceCommand, handler, "", "confluence", "page", "list")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
}

func TestConfluencePageRowMapping(t *testing.T) {
	item := map[string]any{"id": "123", "title": "Runbook", "spaceId": "42", "status": "current"}
	row := confluencePageRow(item)
	want := []string{"123", "Runbook", "42", "current"}
	for i := range want {
		if row[i] != want[i] {
			t.Fatalf("row = %v, want %v", row, want)
		}
	}
}

func TestConfluencePageViewRequest(t *testing.T) {
	r := execConv(t, newConfluenceCommand, jsonOK(`{"id":"123","title":"Runbook"}`), "", "confluence", "page", "view", "123")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	req := r.requests[0]
	if req.Method != http.MethodGet || req.Path != "/wiki/api/v2/pages/123" {
		t.Fatalf("request = %s %s, want GET /wiki/api/v2/pages/123", req.Method, req.Path)
	}
}

func TestConfluencePagePairsMapping(t *testing.T) {
	item := map[string]any{
		"id": "123", "title": "Runbook", "spaceId": "42", "status": "current",
		"version": map[string]any{"number": float64(3)}, "createdAt": "2026-01-01",
	}
	pairs := confluencePagePairs(item)
	got := map[string]string{}
	for _, p := range pairs {
		got[p[0]] = p[1]
	}
	want := map[string]string{
		"ID": "123", "Title": "Runbook", "Space ID": "42", "Status": "current",
		"Version": "3", "Created At": "2026-01-01",
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("pairs[%q] = %q, want %q (pairs=%v)", k, got[k], v, pairs)
		}
	}
}
