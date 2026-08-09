//go:build integration

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

// V-10 (spec §9, to be settled before the pagination task is closed): does
// a Jira offset endpoint ever return a *short* page mid-run for a reason
// other than exhaustion — specifically because permission filtering removes
// elements after the server counted them?
//
// It matters because §5 terminates the offset adapters at the first short
// page and deliberately ignores total (whose swagger description
// contradicts itself three ways). If a mid-run page can be short without
// being last, that termination ends the run early. The price is accepted in
// the spec; this test measures whether it is ever actually paid.
//
// The check: walk an issue's comments page by page with a small
// maxResults, and log total against len(comments) for every page. A page
// that is short but not the last one is the failure mode. Use an issue
// whose comments are role- or group-restricted, viewed by an account that
// cannot see all of them — that is the configuration in which the effect,
// if it exists at all, would show up.
//
//	ATL_IT_SITE=acme.atlassian.net \
//	ATL_IT_EMAIL=you@example.com \
//	ATL_IT_TOKEN=... \
//	ATL_IT_ISSUE=ABC-123 \
//	  go test -tags integration ./internal/api/ -run TestV10 -v
//
// The test never asserts an answer: it records the observation so §2/§5 can
// be amended with a measured fact instead of a guess.
func TestV10OffsetShortPageMidRun(t *testing.T) {
	site := os.Getenv("ATL_IT_SITE")
	email := os.Getenv("ATL_IT_EMAIL")
	token := os.Getenv("ATL_IT_TOKEN")
	issue := os.Getenv("ATL_IT_ISSUE")
	if site == "" || email == "" || token == "" || issue == "" {
		t.Skip("V-10: set ATL_IT_SITE, ATL_IT_EMAIL, ATL_IT_TOKEN and ATL_IT_ISSUE (an issue with role-restricted comments, viewed by an account that cannot see all of them); see this test's doc comment for the exact command")
	}

	client := &http.Client{Timeout: 20 * time.Second}
	const pageSize = 2

	shortButNotLast := 0
	for startAt, page := 0, 1; page <= 25; page++ {
		url := fmt.Sprintf("https://%s/rest/api/3/issue/%s/comment?startAt=%d&maxResults=%d", site, issue, startAt, pageSize)
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(email+":"+token)))

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("V-10: request failed: %v", err)
		}
		var body struct {
			StartAt    int               `json:"startAt"`
			MaxResults int               `json:"maxResults"`
			Total      int               `json:"total"`
			Comments   []json.RawMessage `json:"comments"`
		}
		err = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			t.Fatalf("V-10: HTTP %d from %s", resp.StatusCode, url)
		}
		if err != nil {
			t.Fatalf("V-10: decoding page %d: %v", page, err)
		}

		t.Logf("V-10 OBSERVATION page %d: startAt=%d maxResults=%d total=%d len(comments)=%d",
			page, body.StartAt, body.MaxResults, body.Total, len(body.Comments))

		if len(body.Comments) == 0 {
			t.Logf("V-10 OBSERVATION: run ended at an empty page after %d pages", page-1)
			break
		}
		if len(body.Comments) < body.MaxResults {
			// Probe one page further: if it still returns comments, the
			// short page was NOT the end, and §5's termination rule loses
			// data on this endpoint.
			shortButNotLast++
			t.Logf("V-10 OBSERVATION: page %d is short (%d < %d) — checking whether anything follows it",
				page, len(body.Comments), body.MaxResults)
		}
		startAt += body.MaxResults
		if body.MaxResults <= 0 {
			t.Fatal("V-10: maxResults echoed as 0, cannot advance")
		}
	}
	if shortButNotLast > 0 {
		t.Logf("V-10 OBSERVATION: %d short page(s) seen mid-run — compare the counts above; a short page followed by a non-empty one confirms the risk §5 documents", shortButNotLast)
	} else {
		t.Log("V-10 OBSERVATION: no short page occurred before the end of the run under this fixture")
	}
}
