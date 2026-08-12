package api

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

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

type recordedRequest struct {
	Method string
	Path   string
	Query  string
	Body   string
}

type paginateResult struct {
	stdout   string
	warnings []string
	err      error
	exit     exitcode.Code
	requests []recordedRequest
}

// items decodes stdout as the JSON array it must always be, whatever the
// outcome: every assertion in this file checks the exit code and stdout
// together, because "exit 1 with a truncated document" and "exit 1 with a
// complete document" are different promises (spec §5).
func (r paginateResult) items(t *testing.T) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatalf("stdout is not a valid JSON array (%v): %q", err, r.stdout)
	}
	return out
}

type allowAllHosts struct{}

func (allowAllHosts) Allows(string) bool { return true }

// runPaginate drives Paginate against an httptest server. handler receives
// the zero-based page index so fixtures can be written as a fixed page
// sequence.
func runPaginate(t *testing.T, startPath string, handler func(w http.ResponseWriter, r *http.Request, page int), mut func(*PaginateOptions)) paginateResult {
	t.Helper()
	res := paginateResult{}
	page := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		res.requests = append(res.requests, recordedRequest{
			Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: string(body),
		})
		handler(w, r, page)
		page++
	}))
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	req, err := http.NewRequest(http.MethodGet, srv.URL+startPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := PaginateOptions{
		Client:    srv.Client(),
		Request:   req,
		BaseURL:   srv.URL,
		Product:   "jira",
		Allowlist: allowAllHosts{},
		Out:       &out,
		Warnf:     func(format string, args ...any) { res.warnings = append(res.warnings, fmt.Sprintf(format, args...)) },
	}
	if mut != nil {
		mut(&opts)
	}
	res.err = Paginate(context.Background(), opts)
	res.stdout = out.String()
	res.exit = exitcode.From(res.err)
	return res
}

// pages serves a fixed sequence of bodies, one per request.
func pages(bodies ...string) func(http.ResponseWriter, *http.Request, int) {
	return func(w http.ResponseWriter, _ *http.Request, page int) {
		w.Header().Set("Content-Type", "application/json")
		if page >= len(bodies) {
			// A fixture that runs off the end means the run did not
			// terminate where it should have; make that loud rather than
			// letting it look like an empty last page.
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"errorMessages":["fixture exhausted at page %d"]}`, page)
			return
		}
		io.WriteString(w, bodies[page])
	}
}

func wantOK(t *testing.T, r paginateResult) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("exit %d (%v); stdout=%s", r.exit, r.err, r.stdout)
	}
}

// ---------------------------------------------------------------------------
// single page, empty result, last page without a cursor — per adapter
// ---------------------------------------------------------------------------

// singlePageBodies is the "first page is also the last" fixture for every
// adapter: no next, no nextPageToken, no Link header, no _links.next. This
// is what Bitbucket answers live for a 4-result query with pagelen=100
// (spec §5), and detecting on the cursor field would make every one of
// these look like an unknown format.
var singlePageBodies = map[string]string{
	"bitbucket":       `{"values":[{"n":1}],"page":1,"pagelen":100,"size":1}`,
	"confluence":      `{"results":[{"n":1}]}`,
	"jira-cursor":     `{"issues":[{"n":1}],"isLast":true}`,
	"jira-offset":     `{"startAt":0,"maxResults":100,"total":1,"values":[{"n":1}]}`,
	"jira-bare-array": `[{"n":1}]`,
}

func TestPaginateSinglePageExitsZero(t *testing.T) {
	for name, body := range singlePageBodies {
		t.Run(name, func(t *testing.T) {
			r := runPaginate(t, "/x?maxResults=100", pages(body), nil)
			wantOK(t, r)
			if got := r.items(t); len(got) != 1 || string(got[0]) != `{"n":1}` {
				t.Fatalf("items = %s", r.stdout)
			}
			if len(r.requests) != 1 {
				t.Fatalf("made %d requests, want 1", len(r.requests))
			}
		})
	}
}

var emptyPageBodies = map[string]string{
	"bitbucket":       `{"values":[],"page":1,"pagelen":100,"size":0}`,
	"confluence":      `{"results":[]}`,
	"jira-cursor":     `{"issues":[],"isLast":true}`,
	"jira-offset":     `{"startAt":0,"maxResults":100,"total":0,"values":[]}`,
	"jira-bare-array": `[]`,
}

func TestPaginateEmptyResultExitsZero(t *testing.T) {
	for name, body := range emptyPageBodies {
		t.Run(name, func(t *testing.T) {
			r := runPaginate(t, "/x?maxResults=100", pages(body), nil)
			wantOK(t, r)
			if strings.TrimSpace(r.stdout) != "[]" {
				t.Fatalf("stdout = %q, want []", r.stdout)
			}
		})
	}
}

func TestPaginateLastPageWithoutNextExitsZero(t *testing.T) {
	cases := map[string][]string{
		"bitbucket": {
			`{"values":[{"n":1}],"page":1,"pagelen":1,"size":2,"next":"%[1]s/x?page=2"}`,
			`{"values":[{"n":2}],"page":2,"pagelen":1,"size":2}`,
		},
		"confluence": {
			`{"results":[{"n":1}],"_links":{"next":"/x?cursor=b"}}`,
			`{"results":[{"n":2}],"_links":{}}`,
		},
		"jira-cursor": {
			`{"issues":[{"n":1}],"nextPageToken":"b","isLast":false}`,
			`{"issues":[{"n":2}],"isLast":false}`,
		},
		"jira-offset": {
			`{"startAt":0,"maxResults":1,"total":2,"values":[{"n":1}]}`,
			`{"startAt":1,"maxResults":1,"total":2,"values":[]}`,
		},
		"jira-bare-array": {
			`[{"n":1}]`,
			`[]`,
		},
	}
	for name, bodies := range cases {
		t.Run(name, func(t *testing.T) {
			var srvURL string
			r := runPaginate(t, "/x?maxResults=1", func(w http.ResponseWriter, req *http.Request, page int) {
				srvURL = "http://" + req.Host
				if page >= len(bodies) {
					t.Errorf("run did not stop: request %d", page+1)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				io.WriteString(w, strings.ReplaceAll(bodies[page], "%[1]s", srvURL))
			}, nil)
			wantOK(t, r)
			got := r.items(t)
			if len(got) < 1 {
				t.Fatalf("harvested nothing: %q", r.stdout)
			}
			if string(got[0]) != `{"n":1}` {
				t.Fatalf("items = %s", r.stdout)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// offset adapter
// ---------------------------------------------------------------------------

func TestPaginateOffsetServerCapsMaxResults(t *testing.T) {
	// Requested 500, answered with 100: the step must be the echoed value,
	// or startAt jumps by 500 and skips 400 items — and the 100-item page
	// looks short against 500 and truncates the run after page one
	// (spec §5, live-verified).
	full := func(startAt int) string {
		items := make([]string, 100)
		for i := range items {
			items[i] = fmt.Sprintf(`{"i":%d}`, startAt+i)
		}
		return fmt.Sprintf(`{"startAt":%d,"maxResults":100,"total":250,"values":[%s]}`, startAt, strings.Join(items, ","))
	}
	r := runPaginate(t, "/x?maxResults=500&startAt=0", func(w http.ResponseWriter, req *http.Request, page int) {
		switch page {
		case 0:
			io.WriteString(w, full(0))
		case 1:
			io.WriteString(w, full(100))
		case 2:
			io.WriteString(w, `{"startAt":200,"maxResults":100,"total":250,"values":[{"i":200}]}`)
		default:
			t.Errorf("unexpected request %d", page+1)
		}
	}, nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 201 {
		t.Fatalf("harvested %d items, want 201", got)
	}
	if len(r.requests) != 3 {
		t.Fatalf("made %d requests, want 3", len(r.requests))
	}
	if r.requests[1].Query != "maxResults=500&startAt=100" {
		t.Fatalf("page 2 query = %q, want startAt=100 (step from the echoed maxResults)", r.requests[1].Query)
	}
}

func TestPaginateOffsetWithoutIsLastContinuesToShortPage(t *testing.T) {
	// PageOfComments: no isLast, no nextPage. 250 comments must all arrive;
	// ending after page 1 would deliver 50 of 250, silently.
	page := func(startAt, n int) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(`{"i":%d}`, startAt+i)
		}
		return fmt.Sprintf(`{"startAt":%d,"maxResults":50,"total":250,"comments":[%s]}`, startAt, strings.Join(items, ","))
	}
	r := runPaginate(t, "/x?maxResults=50", pages(page(0, 50), page(50, 50), page(100, 50), page(150, 50), page(200, 50), page(250, 0)), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 250 {
		t.Fatalf("harvested %d comments, want 250", got)
	}
}

func TestPaginateOffsetTotalIsPerPageStillHarvestsAll(t *testing.T) {
	// The worklog reading of total: it is the number of results *on the
	// page*. Terminating on total would stop after page 1.
	r := runPaginate(t, "/x?maxResults=2", pages(
		`{"startAt":0,"maxResults":2,"total":2,"worklogs":[{"n":1},{"n":2}]}`,
		`{"startAt":2,"maxResults":2,"total":2,"worklogs":[{"n":3},{"n":4}]}`,
		`{"startAt":4,"maxResults":2,"total":1,"worklogs":[{"n":5}]}`,
	), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 5 {
		t.Fatalf("harvested %d worklogs, want 5", got)
	}
	if len(r.warnings) != 0 {
		t.Fatalf("no isLast in these pages, so total must not produce a warning; got %v", r.warnings)
	}
}

func TestPaginateOffsetEmptyPageBeforeTotalExitsZero(t *testing.T) {
	// total says 250, but the page at startAt=100 comes back empty because
	// permission filtering removed what the count included. A complete
	// result must not be reported as truncated (spec §5).
	r := runPaginate(t, "/x?maxResults=100", pages(
		`{"startAt":0,"maxResults":100,"total":250,"values":[`+repeatItems(100)+`]}`,
		`{"startAt":100,"maxResults":100,"total":250,"values":[]}`,
	), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 100 {
		t.Fatalf("harvested %d, want 100", got)
	}
	if len(r.warnings) != 0 {
		t.Fatalf("an empty page is a clean end, not a truncation: %v", r.warnings)
	}
}

func TestPaginateOffsetExceedsTotalWarnsOnlyWithIsLast(t *testing.T) {
	t.Run("PageBeanWithIsLast", func(t *testing.T) {
		r := runPaginate(t, "/x?maxResults=2", pages(
			`{"startAt":0,"maxResults":2,"total":3,"isLast":false,"values":[{"n":1},{"n":2}]}`,
			`{"startAt":2,"maxResults":2,"total":3,"isLast":true,"values":[{"n":3},{"n":4}]}`,
		), nil)
		wantOK(t, r)
		if len(r.warnings) == 0 {
			t.Fatal("harvesting more than total on a PageBean (which does mean the grand total) must warn")
		}
	})
	t.Run("WorklogWithoutIsLast", func(t *testing.T) {
		r := runPaginate(t, "/x?maxResults=2", pages(
			`{"startAt":0,"maxResults":2,"total":2,"worklogs":[{"n":1},{"n":2}]}`,
			`{"startAt":2,"maxResults":2,"total":2,"worklogs":[{"n":3},{"n":4}]}`,
			`{"startAt":4,"maxResults":2,"total":0,"worklogs":[]}`,
		), nil)
		wantOK(t, r)
		if len(r.warnings) != 0 {
			t.Fatalf("without isLast, total means the page length and must never warn: %v", r.warnings)
		}
	})
}

func TestPaginateOffsetMaxResultsMissingOnLaterPage(t *testing.T) {
	// Page 2 omits maxResults and the request carried none: the step falls
	// back to page one's value. Anything else stalls at startAt=0.
	r := runPaginate(t, "/x", pages(
		`{"startAt":0,"maxResults":2,"total":4,"values":[{"n":1},{"n":2}]}`,
		`{"startAt":2,"total":4,"values":[{"n":3},{"n":4}]}`,
		`{"startAt":4,"maxResults":2,"total":4,"values":[]}`,
	), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 4 {
		t.Fatalf("harvested %d, want 4", got)
	}
	if r.requests[2].Query != "startAt=4" {
		t.Fatalf("page 3 query = %q, want startAt=4 (step carried over from page one)", r.requests[2].Query)
	}
}

func TestPaginateOffsetStartAtNotAdvancingLoopGuard(t *testing.T) {
	// maxResults:0 with a non-empty item list. Synthetic on purpose: Jira
	// clamps maxResults=0 up to 1 live, but the guard must exist or a
	// server answering this way produces 100 identical requests.
	r := runPaginate(t, "/x", pages(
		`{"startAt":0,"maxResults":0,"total":4,"values":[{"n":1},{"n":2}]}`,
		`{"startAt":0,"maxResults":0,"total":4,"values":[{"n":1},{"n":2}]}`,
	), nil)
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if got := len(r.items(t)); got != 2 {
		t.Fatalf("the loop guard must still emit what was harvested; got %d items: %q", got, r.stdout)
	}
	if len(r.requests) != 1 {
		t.Fatalf("made %d requests, want 1 — the guard must fire before repeating it", len(r.requests))
	}
}

func TestPaginateOffsetStartAtGoingBackwardsLoopGuard(t *testing.T) {
	// A negative echoed maxResults would walk startAt backwards, which is
	// not a repeat of a seen request and so escapes the seen-signature
	// guard: strict monotonicity is a separate rule.
	r := runPaginate(t, "/x?startAt=10", pages(
		`{"startAt":10,"maxResults":-5,"total":40,"values":[{"n":1},{"n":2}]}`,
	), nil)
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if got := len(r.items(t)); got != 2 {
		t.Fatalf("items = %q", r.stdout)
	}
}

func TestPaginateOffsetFullLastPageAtLimitWithAndWithoutIsLast(t *testing.T) {
	t.Run("WithIsLastTrue", func(t *testing.T) {
		r := runPaginate(t, "/x?maxResults=2", pages(
			`{"startAt":0,"maxResults":2,"total":4,"isLast":false,"values":[{"n":1},{"n":2}]}`,
			`{"startAt":2,"maxResults":2,"total":4,"isLast":true,"values":[{"n":3},{"n":4}]}`,
		), func(o *PaginateOptions) { o.MaxPages = 2 })
		wantOK(t, r)
		if len(r.warnings) != 0 {
			t.Fatalf("a run that ends regularly on the limit page is complete: %v", r.warnings)
		}
	})
	t.Run("WithoutIsLast", func(t *testing.T) {
		r := runPaginate(t, "/x?maxResults=2", pages(
			`{"startAt":0,"maxResults":2,"total":4,"values":[{"n":1},{"n":2}]}`,
			`{"startAt":2,"maxResults":2,"total":4,"values":[{"n":3},{"n":4}]}`,
		), func(o *PaginateOptions) { o.MaxPages = 2; o.MaxPagesExplicit = true })
		wantOK(t, r)
		if len(r.warnings) == 0 {
			t.Fatal("an exactly full page without isLast must be assumed to have a successor and report truncation")
		}
	})
}

// ---------------------------------------------------------------------------
// cursor adapter
// ---------------------------------------------------------------------------

func TestPaginateJiraIsLastTrueWithRepeatedTokenExitsZero(t *testing.T) {
	// The documented Jira bug: nextPageToken repeats. isLast terminates
	// before any cursor comparison, so a complete harvest stays exit 0.
	r := runPaginate(t, "/rest/api/3/search/jql", pages(
		`{"issues":[{"n":1}],"nextPageToken":"t","isLast":false}`,
		`{"issues":[{"n":2}],"nextPageToken":"t","isLast":true}`,
	), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 2 {
		t.Fatalf("items = %q", r.stdout)
	}
}

func TestPaginateJiraPostCursorInBody(t *testing.T) {
	srv := httptest.NewServer(nil)
	srv.Close()
	r := runPaginate(t, "/rest/api/3/search/jql", pages(
		`{"issues":[{"n":1}],"nextPageToken":"tok2","isLast":false}`,
		`{"issues":[{"n":2}],"isLast":true}`,
	), func(o *PaginateOptions) {
		body := []byte(`{"jql":"project = ABC","maxResults":50}`)
		req, err := http.NewRequest(http.MethodPost, o.Request.URL.String(), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		o.Request = req
	})
	wantOK(t, r)
	if len(r.requests) != 2 {
		t.Fatalf("made %d requests, want 2", len(r.requests))
	}
	second := r.requests[1]
	if second.Method != http.MethodPost {
		t.Fatalf("page 2 method = %s, want POST — the method must not change", second.Method)
	}
	if second.Query != "" {
		t.Fatalf("page 2 query = %q, want empty: the POST cursor belongs in the body", second.Query)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(second.Body), &got); err != nil {
		t.Fatalf("page 2 body is not JSON: %q", second.Body)
	}
	if got["nextPageToken"] != "tok2" {
		t.Fatalf("page 2 body = %s, want nextPageToken=tok2", second.Body)
	}
	if got["jql"] != "project = ABC" {
		t.Fatalf("page 2 body lost the original query: %s", second.Body)
	}
}

func TestPaginateJiraGetCursorAsQueryParam(t *testing.T) {
	r := runPaginate(t, "/rest/api/3/search/jql?jql=project+%3D+ABC", pages(
		`{"issues":[{"n":1}],"nextPageToken":"tok2","isLast":false}`,
		`{"issues":[{"n":2}],"isLast":true}`,
	), nil)
	wantOK(t, r)
	second := r.requests[1]
	if second.Method != http.MethodGet {
		t.Fatalf("page 2 method = %s, want GET", second.Method)
	}
	if second.Body != "" {
		t.Fatalf("a GET must not grow a body: %q", second.Body)
	}
	if !strings.Contains(second.Query, "nextPageToken=tok2") || !strings.Contains(second.Query, "jql=project") {
		t.Fatalf("page 2 query = %q, want the cursor added and the original parameters kept", second.Query)
	}
}

// ---------------------------------------------------------------------------
// confluence adapter
// ---------------------------------------------------------------------------

func TestPaginateConfluenceRelativeLinkKeepsCloudIDPrefix(t *testing.T) {
	// Base carries the gateway prefix /ex/confluence/CID; the reference is
	// root-absolute. Joining by RFC 3986 resolution would drop the prefix
	// entirely, so this test fails under ResolveReference (spec §2.2, §5).
	const prefix = "/ex/confluence/CID"
	r := runPaginate(t, prefix+"/wiki/api/v2/pages?limit=1", func(w http.ResponseWriter, req *http.Request, page int) {
		switch page {
		case 0:
			w.Header().Set("Link", `</wiki/api/v2/pages?limit=1&cursor=X>; rel="next"`)
			io.WriteString(w, `{"results":[{"n":1}]}`)
		case 1:
			io.WriteString(w, `{"results":[{"n":2}]}`)
		default:
			t.Errorf("unexpected request %d", page+1)
		}
	}, func(o *PaginateOptions) {
		o.BaseURL = o.Request.URL.Scheme + "://" + o.Request.URL.Host + prefix
		o.Product = "confluence"
	})
	wantOK(t, r)
	if len(r.requests) != 2 {
		t.Fatalf("made %d requests, want 2", len(r.requests))
	}
	if got := r.requests[1].Path; got != prefix+"/wiki/api/v2/pages" {
		t.Fatalf("page 2 path = %q, want %q — the gateway prefix must survive", got, prefix+"/wiki/api/v2/pages")
	}
	if !strings.Contains(r.requests[1].Query, "cursor=X") {
		t.Fatalf("page 2 query = %q", r.requests[1].Query)
	}
}

func TestPaginateConfluenceFallsBackToLinksNext(t *testing.T) {
	const prefix = "/ex/confluence/CID"
	r := runPaginate(t, prefix+"/wiki/api/v2/pages", func(w http.ResponseWriter, req *http.Request, page int) {
		switch page {
		case 0:
			// No Link header at all: a proxy stripped it, or the deployment
			// never sends it. _links.next carries the same reference.
			io.WriteString(w, `{"results":[{"n":1}],"_links":{"next":"/wiki/api/v2/pages?cursor=Y","base":"https://x.atlassian.net/wiki"}}`)
		case 1:
			io.WriteString(w, `{"results":[{"n":2}],"_links":{}}`)
		default:
			t.Errorf("unexpected request %d", page+1)
		}
	}, func(o *PaginateOptions) {
		o.BaseURL = o.Request.URL.Scheme + "://" + o.Request.URL.Host + prefix
		o.Product = "confluence"
	})
	wantOK(t, r)
	if len(r.requests) != 2 {
		t.Fatalf("made %d requests, want 2", len(r.requests))
	}
	if got := r.requests[1].Path; got != prefix+"/wiki/api/v2/pages" {
		t.Fatalf("page 2 path = %q, want the prefix preserved on the _links.next path too", got)
	}
	if !strings.Contains(r.requests[1].Query, "cursor=Y") {
		t.Fatalf("page 2 query = %q", r.requests[1].Query)
	}
}

func TestPaginateConfluenceLinkHeaderWinsOverLinksNext(t *testing.T) {
	r := runPaginate(t, "/wiki/api/v2/pages", func(w http.ResponseWriter, req *http.Request, page int) {
		switch page {
		case 0:
			w.Header().Set("Link", `</wiki/api/v2/pages?cursor=header>; rel="next"`)
			io.WriteString(w, `{"results":[{"n":1}],"_links":{"next":"/wiki/api/v2/pages?cursor=body"}}`)
		default:
			io.WriteString(w, `{"results":[{"n":2}]}`)
		}
	}, func(o *PaginateOptions) { o.Product = "confluence" })
	wantOK(t, r)
	if !strings.Contains(r.requests[1].Query, "cursor=header") {
		t.Fatalf("page 2 query = %q, want the Link header to win", r.requests[1].Query)
	}
}

// ---------------------------------------------------------------------------
// bare array adapter
// ---------------------------------------------------------------------------

func TestPaginateBareArrayUsesStartAtUntilShortPage(t *testing.T) {
	r := runPaginate(t, "/rest/api/3/users/search?maxResults=2", pages(
		`[{"n":1},{"n":2}]`,
		`[{"n":3},{"n":4}]`,
		`[{"n":5}]`,
	), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 5 {
		t.Fatalf("harvested %d, want 5", got)
	}
	if r.requests[1].Query != "maxResults=2&startAt=2" {
		t.Fatalf("page 2 query = %q", r.requests[1].Query)
	}
}

func TestPaginateBareArrayEmptyFirstPageExitsZero(t *testing.T) {
	// Empty search result and no maxResults in the request: the page size
	// would fall back to len(page one) = 0, so anything but "0 elements
	// ends the run first" is an infinite loop or a bogus loop-guard error.
	r := runPaginate(t, "/rest/api/3/users/search", pages(`[]`), nil)
	wantOK(t, r)
	if strings.TrimSpace(r.stdout) != "[]" {
		t.Fatalf("stdout = %q", r.stdout)
	}
	if len(r.requests) != 1 {
		t.Fatalf("made %d requests, want 1", len(r.requests))
	}
}

// ---------------------------------------------------------------------------
// unknown shapes, hosts, guards and limits
// ---------------------------------------------------------------------------

func TestPaginateUnknownShapeFailsLoud(t *testing.T) {
	r := runPaginate(t, "/x", pages(`{"accountId":"a","displayName":"b"}`), nil)
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if strings.TrimSpace(r.stdout) != "" {
		t.Fatalf("nothing may be emitted for an unrecognised shape, got %q", r.stdout)
	}
}

func TestPaginateNextURLForeignHostAborts(t *testing.T) {
	r := runPaginate(t, "/x", pages(
		`{"values":[{"n":1}],"page":1,"pagelen":1,"size":9,"next":"https://evil.example.com/2"}`,
	), func(o *PaginateOptions) {
		o.Product = "bitbucket"
		o.Allowlist = transport.Allowlist{SiteHost: o.Request.URL.Hostname()}
	})
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if len(r.requests) != 1 {
		t.Fatalf("made %d requests: the foreign host must be refused before the request", len(r.requests))
	}
	if !strings.Contains(r.err.Error(), "evil.example.com") {
		t.Fatalf("error does not name the refused host: %v", r.err)
	}
	if got := len(r.items(t)); got != 1 {
		t.Fatalf("the page already harvested must survive: %q", r.stdout)
	}
}

func TestPaginateLoopGuardEmitsCollectedPages(t *testing.T) {
	// 40 good pages, then a repeated cursor. The harvest must survive as a
	// valid, closed array; a server-side cursor bug must not cost the data.
	const good = 40
	r := runPaginate(t, "/x", func(w http.ResponseWriter, _ *http.Request, page int) {
		token := fmt.Sprintf("t%d", page+1)
		if page+1 >= good {
			token = fmt.Sprintf("t%d", good-1) // already seen
		}
		fmt.Fprintf(w, `{"issues":[{"n":%d}],"nextPageToken":%q,"isLast":false}`, page, token)
	}, nil)
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if got := len(r.items(t)); got != good {
		t.Fatalf("harvested %d items, want %d", got, good)
	}
	if !strings.Contains(r.err.Error(), "repeat") && !strings.Contains(r.err.Error(), "loop") {
		t.Fatalf("error should name the loop: %v", r.err)
	}
}

func TestPaginateMaxPagesExplicitIsZeroDefaultIsOne(t *testing.T) {
	bodies := []string{
		`{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`,
		`{"issues":[{"n":2}],"nextPageToken":"b","isLast":false}`,
	}
	t.Run("explicit", func(t *testing.T) {
		r := runPaginate(t, "/x", pages(bodies...), func(o *PaginateOptions) {
			o.MaxPages, o.MaxPagesExplicit = 2, true
		})
		wantOK(t, r)
		if len(r.warnings) == 0 {
			t.Fatal("an explicit limit that truncates must say so on stderr")
		}
		if got := len(r.items(t)); got != 2 {
			t.Fatalf("items = %q", r.stdout)
		}
	})
	t.Run("default", func(t *testing.T) {
		r := runPaginate(t, "/x", pages(bodies...), func(o *PaginateOptions) {
			o.MaxPages, o.MaxPagesExplicit = 2, false
		})
		if r.exit != exitcode.Error {
			t.Fatalf("exit %d, want 1: a limit the user never chose must not truncate silently", r.exit)
		}
		if got := len(r.items(t)); got != 2 {
			t.Fatalf("stdout must still be the complete harvest as a valid array: %q", r.stdout)
		}
	})
}

func TestPaginateExactlyMaxPagesCompleteNoWarning(t *testing.T) {
	r := runPaginate(t, "/x", pages(
		`{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`,
		`{"issues":[{"n":2}],"isLast":true}`,
	), func(o *PaginateOptions) { o.MaxPages, o.MaxPagesExplicit = 2, true })
	wantOK(t, r)
	if len(r.warnings) != 0 {
		t.Fatalf("a run that ends regularly on the limit page is complete: %v", r.warnings)
	}
}

func TestPaginateStreamNoHalfWrittenArrayOnMidStreamError(t *testing.T) {
	r := runPaginate(t, "/x", func(w http.ResponseWriter, _ *http.Request, page int) {
		if page == 0 {
			io.WriteString(w, `{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `{"errorMessages":["boom"]}`)
	}, nil)
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	got := r.items(t) // must parse: the array is closed properly
	if len(got) != 1 || string(got[0]) != `{"n":1}` {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

func TestPaginateFirstPageErrorWritesNothing(t *testing.T) {
	r := runPaginate(t, "/x", func(w http.ResponseWriter, _ *http.Request, _ int) {
		w.WriteHeader(http.StatusUnauthorized)
	}, nil)
	if r.exit != exitcode.Auth {
		t.Fatalf("exit %d, want 4", r.exit)
	}
	if r.stdout != "" {
		t.Fatalf("the opening bracket must wait for a successful first page, got %q", r.stdout)
	}
}

func TestPaginateSlurpReturnsPageObjects(t *testing.T) {
	cases := map[string]struct {
		start  string
		bodies []string
		want   []string
	}{
		"jira-cursor": {"/x", []string{
			`{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`,
			`{"issues":[{"n":2}],"isLast":true}`,
		}, []string{`"issues"`, `"nextPageToken"`}},
		"jira-bare-array": {"/x?maxResults=1", []string{`[{"n":1}]`, `[]`}, []string{`[{"n":1}]`}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := runPaginate(t, c.start, pages(c.bodies...), func(o *PaginateOptions) { o.Slurp = true })
			wantOK(t, r)
			got := r.items(t)
			if len(got) != len(c.bodies) {
				t.Fatalf("slurp emitted %d page objects, want %d: %q", len(got), len(c.bodies), r.stdout)
			}
			for _, want := range c.want {
				if !strings.Contains(r.stdout, want) {
					t.Fatalf("slurp output %q does not contain %s", r.stdout, want)
				}
			}
		})
	}
}

func TestPaginateBufferedBranchMidStreamErrorEmitsFilteredPartial(t *testing.T) {
	// With --jq the run buffers, but the promise is the same: what was
	// harvested is emitted, filtered, and the failure goes to the exit code.
	r := runPaginate(t, "/x", func(w http.ResponseWriter, _ *http.Request, page int) {
		if page == 0 {
			io.WriteString(w, `{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `{"errorMessages":["boom"]}`)
	}, func(o *PaginateOptions) {
		o.Filter = func(doc []byte) ([]byte, error) {
			var items []map[string]int
			if err := json.Unmarshal(doc, &items); err != nil {
				return nil, err
			}
			return []byte(fmt.Sprintf("filtered:%d\n", len(items))), nil
		}
	})
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if strings.TrimSpace(r.stdout) != "filtered:1" {
		t.Fatalf("stdout = %q, want the harvested page filtered", r.stdout)
	}
}

func TestPaginateBufferedBranchFiltersCompleteRun(t *testing.T) {
	r := runPaginate(t, "/x", pages(
		`{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`,
		`{"issues":[{"n":2}],"isLast":true}`,
	), func(o *PaginateOptions) {
		o.Filter = func(doc []byte) ([]byte, error) { return append([]byte("ok:"), doc...), nil }
	})
	wantOK(t, r)
	if strings.TrimSpace(r.stdout) != `ok:[{"n":1},{"n":2}]` {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

func TestPaginateIndentProducesReadableArray(t *testing.T) {
	r := runPaginate(t, "/x", pages(`{"issues":[{"n":1},{"n":2}],"isLast":true}`), func(o *PaginateOptions) {
		o.Indent = true
	})
	wantOK(t, r)
	if !strings.Contains(r.stdout, "\n  {") {
		t.Fatalf("indented output expected, got %q", r.stdout)
	}
	r.items(t) // still valid JSON
}

func repeatItems(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"i":%d}`, i)
	}
	return strings.Join(parts, ",")
}

// rotatingAuth stands in for a credential that changes between pages — an
// access token refreshed mid-run (spec §4.4, §4.6). Header inheritance
// alone would carry the *stale* value forward, so this is what makes
// re-applying the authenticator per page observable.
type rotatingAuth struct{ n int }

func (a *rotatingAuth) Kind() string { return "api-token" }

func (a *rotatingAuth) Apply(r *http.Request) error {
	a.n++
	r.Header.Set("Authorization", fmt.Sprintf("Bearer token-%d", a.n))
	return nil
}

func TestPaginateReSignsEveryFollowUpRequest(t *testing.T) {
	var got []string
	r := runPaginate(t, "/x", func(w http.ResponseWriter, req *http.Request, page int) {
		got = append(got, req.Header.Get("Authorization"))
		if page == 0 {
			io.WriteString(w, `{"issues":[{"n":1}],"nextPageToken":"a","isLast":false}`)
			return
		}
		io.WriteString(w, `{"issues":[{"n":2}],"isLast":true}`)
	}, func(o *PaginateOptions) {
		a := &rotatingAuth{}
		o.Auth = a
		if err := a.Apply(o.Request); err != nil {
			t.Fatal(err)
		}
	})
	wantOK(t, r)
	if len(got) != 2 || got[0] != "Bearer token-1" || got[1] != "Bearer token-2" {
		t.Fatalf("authorization per page = %v, want the credential re-applied on the follow-up", got)
	}
}

func TestPaginateWithoutAllowlistRefusesToRequestAnything(t *testing.T) {
	// Fail closed: a caller that forgot to configure an allowlist must not
	// end up with unrestricted access (the same rule transport.New applies).
	r := runPaginate(t, "/x", pages(`{"issues":[],"isLast":true}`), func(o *PaginateOptions) {
		o.Allowlist = nil
	})
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if len(r.requests) != 0 {
		t.Fatal("no request may go out without an allowlist")
	}
}

func TestPaginateOffsetShortPageWithIsLastFalseWarns(t *testing.T) {
	// §5 stops offset runs at the first short page and accepts that an
	// endpoint filtering items after counting them ends the run early
	// (V-10). Exit 0 is correct — but the envelope saying isLast:false while
	// the page is short is the one observable symptom, and it must reach
	// stderr or the risk stays a footnote nobody can measure.
	r := runPaginate(t, "/x?maxResults=5", pages(
		`{"startAt":0,"maxResults":5,"total":40,"isLast":false,"values":[{"n":1},{"n":2}]}`,
	), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 2 {
		t.Fatalf("items = %q", r.stdout)
	}
	if len(r.warnings) != 1 || !strings.Contains(r.warnings[0], "isLast") {
		t.Fatalf("warnings = %v, want one naming the contradiction", r.warnings)
	}
}

func TestPaginateOffsetShortPageWithoutIsLastIsSilent(t *testing.T) {
	// The isolation half. PageOfComments has no isLast and a total that
	// means the page length; a warning here would fire on the last page of
	// every ordinary run and teach users to ignore the message — the exact
	// failure mode §5 rejects for the total warning.
	r := runPaginate(t, "/x?maxResults=5", pages(
		`{"startAt":0,"maxResults":5,"total":5,"comments":[{"n":1},{"n":2},{"n":3},{"n":4},{"n":5}]}`,
		`{"startAt":5,"maxResults":5,"total":2,"comments":[{"n":6},{"n":7}]}`,
	), nil)
	wantOK(t, r)
	if len(r.warnings) != 0 {
		t.Fatalf("a short page without isLast is the normal end of a run: %v", r.warnings)
	}
}

func TestPaginateOffsetShortPageWithIsLastTrueIsSilent(t *testing.T) {
	// isLast:true terminates at check (3), before the short-page branch, so
	// a complete run must stay quiet even though its last page is short.
	r := runPaginate(t, "/x?maxResults=5", pages(
		`{"startAt":0,"maxResults":5,"total":2,"isLast":true,"values":[{"n":1},{"n":2}]}`,
	), nil)
	wantOK(t, r)
	if len(r.warnings) != 0 {
		t.Fatalf("warnings = %v", r.warnings)
	}
}

func TestPaginateConfluenceNonRootRelativeRefIsAnError(t *testing.T) {
	// Concatenation only has a defined meaning for a root-absolute
	// reference. A relative one must fail rather than be silently rewritten
	// into a URL that looks valid and points at the wrong path.
	r := runPaginate(t, "/ex/confluence/CID/wiki/api/v2/pages", func(w http.ResponseWriter, _ *http.Request, page int) {
		if page > 0 {
			t.Errorf("no follow-up request may be made for an unresolvable reference")
		}
		io.WriteString(w, `{"results":[{"n":1}],"_links":{"next":"?cursor=X"}}`)
	}, func(o *PaginateOptions) { o.Product = "confluence" })
	if r.exit != exitcode.Error {
		t.Fatalf("exit %d, want 1", r.exit)
	}
	if got := len(r.items(t)); got != 1 {
		t.Fatalf("the harvested page must still be emitted: %q", r.stdout)
	}
}

// TestPaginateAdapterIsChosenOnceAndHeldForTheRun pins the rule that page
// one alone selects the adapter, which §5 calls out as necessary rather
// than an optimisation. Page 2 here would select a *different* adapter on
// its own: it drops total (so the offset rule no longer matches) and
// carries page/pagelen/size (so the Bitbucket rule does). Re-detecting per
// page therefore finds no "next", ends the run two items early and reports
// success — the silent truncation §5 exists to prevent.
//
// The fixture is deliberately built so that only re-detection changes the
// answer: an earlier version kept total on page 2, which still matched the
// offset rule first, so the mutation "re-detect on every page" left the
// test green.
func TestPaginateAdapterIsChosenOnceAndHeldForTheRun(t *testing.T) {
	r := runPaginate(t, "/x?maxResults=2", pages(
		`{"startAt":0,"maxResults":2,"total":5,"values":[{"n":1},{"n":2}]}`,
		`{"startAt":2,"maxResults":2,"values":[{"n":3},{"n":4}],"page":2,"pagelen":2,"size":5}`,
		`{"startAt":4,"maxResults":2,"total":5,"values":[{"n":5}]}`,
	), nil)
	wantOK(t, r)
	if got := len(r.items(t)); got != 5 {
		t.Fatalf("harvested %d items, want 5: the adapter chosen on page one must hold for the run", got)
	}
	if len(r.requests) != 3 {
		t.Fatalf("made %d requests, want 3", len(r.requests))
	}
}
