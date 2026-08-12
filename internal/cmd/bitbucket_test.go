package cmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

func TestBitbucketRepoListRequest(t *testing.T) {
	r := execConv(t, newBitbucketCommand, jsonOK(`{"values":[],"page":1,"pagelen":50,"size":0}`), "acme-dev", "bitbucket", "repo", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	req := r.requests[0]
	if req.Method != http.MethodGet || req.Path != "/2.0/repositories/acme-dev" {
		t.Fatalf("request = %s %s, want GET /2.0/repositories/acme-dev", req.Method, req.Path)
	}
	if !strings.Contains(req.Query, "pagelen=50") {
		t.Fatalf("query = %s, want pagelen=50", req.Query)
	}
}

// TestBitbucketRepoListResolvesTargetExactlyOnce and
// TestBitbucketPRViewResolvesTargetExactlyOnce guard I-4 (task 11 review):
// the Bitbucket commands need the workspace out of the resolved target,
// and an earlier draft resolved twice (once to read the workspace, once
// again inside runList/runView) — which would silently double the §4.3
// probe and the §3.5 expiry warnings on every invocation. Verified this
// guard is load-bearing: patching requireBitbucketWorkspace's caller in
// bitbucket.go to route through a second resolve(cmd, product.Bitbucket)
// call (the shape the double-resolve bug had) made
// TestBitbucketRepoListResolvesTargetExactlyOnce fail with "resolved 2
// times, want 1"; reverted after confirming that.
func TestBitbucketRepoListResolvesTargetExactlyOnce(t *testing.T) {
	r, calls := execConvCounting(t, newBitbucketCommand, jsonOK(`{"values":[],"page":1,"pagelen":50,"size":0}`), "acme-dev", "bitbucket", "repo", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if calls != 1 {
		t.Fatalf("resolved %d times, want 1", calls)
	}
}

func TestBitbucketPRViewResolvesTargetExactlyOnce(t *testing.T) {
	r, calls := execConvCounting(t, newBitbucketCommand, jsonOK(`{"id":7,"title":"Add feature"}`), "acme-dev", "bitbucket", "pr", "view", "widgets", "7")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if calls != 1 {
		t.Fatalf("resolved %d times, want 1", calls)
	}
}

// TestBitbucketRepoListNoWorkspaceIsError pins that these commands read the
// workspace from the context (spec §4.2) rather than requiring a flag that
// spec §3.1's flag table does not list for them, and that a context
// without one fails clearly instead of building a malformed path.
func TestBitbucketRepoListNoWorkspaceIsError(t *testing.T) {
	r := execConv(t, newBitbucketCommand, jsonOK(`{}`), "", "bitbucket", "repo", "list")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if len(r.requests) != 0 {
		t.Fatal("no request should be made without a configured workspace")
	}
	if !strings.Contains(r.err.Error(), "bitbucket_workspace") {
		t.Fatalf("error = %v, want it to mention bitbucket_workspace", r.err)
	}
}

// TestBitbucketRepoListPaginatesViaNextLink proves the list command uses
// the real Bitbucket adapter (spec §5, adapter 4: values + page/pagelen/
// size, next is an absolute URL), not a first-page-only shortcut.
func TestBitbucketRepoListPaginatesViaNextLink(t *testing.T) {
	var nextURL string
	page := 0
	mux := http.NewServeMux()
	handlerFn := func(w http.ResponseWriter, r *http.Request) {
		page++
		w.Header().Set("Content-Type", "application/json")
		if page == 1 {
			nextURL = "http://" + r.Host + "/2.0/repositories/acme-dev?page=2"
			w.Write([]byte(`{"values":[{"full_name":"acme-dev/repo-a"}],"page":1,"pagelen":1,"size":2,"next":"` + nextURL + `"}`))
			return
		}
		w.Write([]byte(`{"values":[{"full_name":"acme-dev/repo-b"}],"page":2,"pagelen":1,"size":2}`))
	}
	mux.HandleFunc("/", handlerFn)
	r := execConvWithMux(t, newBitbucketCommand, mux, "acme-dev", "bitbucket", "repo", "list")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	if page != 2 {
		t.Fatalf("made %d requests, want 2", page)
	}
	if !strings.Contains(r.stdout, "repo-a") || !strings.Contains(r.stdout, "repo-b") {
		t.Fatalf("stdout = %s, want both pages merged", r.stdout)
	}
}

func TestBitbucketRepoRowMapping(t *testing.T) {
	item := map[string]any{"name": "Widgets", "full_name": "acme-dev/widgets", "slug": "widgets", "is_private": true, "updated_on": "2026-08-01"}
	row := bitbucketRepoRow(item)
	want := []string{"Widgets", "widgets", "true", "2026-08-01"}
	for i := range want {
		if row[i] != want[i] {
			t.Fatalf("row = %v, want %v", row, want)
		}
	}
}

func TestBitbucketPRListRequest(t *testing.T) {
	r := execConv(t, newBitbucketCommand, jsonOK(`{"values":[],"page":1,"pagelen":50,"size":0}`), "acme-dev", "bitbucket", "pr", "list", "widgets")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	req := r.requests[0]
	if req.Method != http.MethodGet || req.Path != "/2.0/repositories/acme-dev/widgets/pullrequests" {
		t.Fatalf("request = %s %s, want GET /2.0/repositories/acme-dev/widgets/pullrequests", req.Method, req.Path)
	}
}

func TestBitbucketPRRowMapping(t *testing.T) {
	item := map[string]any{"id": float64(7), "title": "Add feature", "state": "OPEN", "author": map[string]any{"display_name": "Ada Lovelace"}}
	row := bitbucketPRRow(item)
	want := []string{"7", "Add feature", "OPEN", "Ada Lovelace"}
	for i := range want {
		if row[i] != want[i] {
			t.Fatalf("row = %v, want %v", row, want)
		}
	}
}

func TestBitbucketPRViewRequest(t *testing.T) {
	r := execConv(t, newBitbucketCommand, jsonOK(`{"id":7,"title":"Add feature"}`), "acme-dev", "bitbucket", "pr", "view", "widgets", "7")
	if r.err != nil {
		t.Fatalf("exit %d: %v", r.exit, r.err)
	}
	req := r.requests[0]
	if req.Method != http.MethodGet || req.Path != "/2.0/repositories/acme-dev/widgets/pullrequests/7" {
		t.Fatalf("request = %s %s, want GET .../pullrequests/7", req.Method, req.Path)
	}
}

func TestBitbucketPRViewNotFoundIsError(t *testing.T) {
	handler := func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"type":"error","error":{"message":"Pull request not found"}}`))
	}
	r := execConv(t, newBitbucketCommand, handler, "acme-dev", "bitbucket", "pr", "view", "widgets", "999")
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
}

func TestBitbucketPRPairsMapping(t *testing.T) {
	item := map[string]any{
		"id": float64(7), "title": "Add feature", "state": "OPEN",
		"author":      map[string]any{"display_name": "Ada Lovelace"},
		"source":      map[string]any{"branch": map[string]any{"name": "feature/x"}},
		"destination": map[string]any{"branch": map[string]any{"name": "main"}},
		"created_on":  "2026-08-01", "updated_on": "2026-08-02",
	}
	pairs := bitbucketPRPairs(item)
	got := map[string]string{}
	for _, p := range pairs {
		got[p[0]] = p[1]
	}
	want := map[string]string{
		"ID": "7", "Title": "Add feature", "State": "OPEN", "Author": "Ada Lovelace",
		"Source": "feature/x", "Destination": "main", "Created On": "2026-08-01", "Updated On": "2026-08-02",
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("pairs[%q] = %q, want %q (pairs=%v)", k, got[k], v, pairs)
		}
	}
}
