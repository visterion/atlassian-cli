//go:build integration

package cmd

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// V-5 (blocking, spec §9): does an authenticated request under the
// gateway base (https://api.atlassian.com/ex/confluence/{cloudId}) still
// need the /wiki prefix, or does the gateway already imply the Confluence
// context and expect a bare /api/v2/… path? The earlier "evidence" for
// keeping /wiki was a 404 from the gateway that only echoed the request
// path back in its body — that proves nothing about which path the
// gateway actually routes.
//
// confluencePath (internal/cmd/confluence.go) currently keeps /wiki
// unconditionally, matching spec §2.2's literal path list and the example
// already shipped in `atl api` (spec §3.2). This test settles it with a
// real, authenticated call against a real cloud id: it requests both
// candidate paths under the gateway base and logs which one (if either)
// succeeds, following the observation-only pattern of
// internal/product/cloudid_integration_test.go — it does not assert an
// answer either way.
//
// Run against a real scoped API token and cloud id:
//
//	ATL_IT_SITE=acme.atlassian.net \
//	ATL_IT_EMAIL=you@example.com \
//	ATL_IT_TOKEN=<scoped-token> \
//	ATL_IT_CLOUDID=<cloud-id> \
//	  go test -tags integration ./internal/cmd/ -run TestV5 -v
func TestV5ConfluenceGatewayWikiPrefix(t *testing.T) {
	email := os.Getenv("ATL_IT_EMAIL")
	token := os.Getenv("ATL_IT_TOKEN")
	cloudID := os.Getenv("ATL_IT_CLOUDID")
	if email == "" || token == "" || cloudID == "" {
		t.Skip("V-5: set ATL_IT_EMAIL, ATL_IT_TOKEN and ATL_IT_CLOUDID to a real scoped API token and cloud id to settle this; see this test's doc comment for the exact command")
	}

	client := &http.Client{Timeout: 15 * time.Second}
	base := "https://api.atlassian.com/ex/confluence/" + cloudID

	// bodySnippet caps what gets logged: enough to tell a genuine JSON
	// answer (a scope/permission error body, e.g. Confluence's
	// {"errors":[...]}) apart from the original ambiguity V-5 exists to
	// kill — a 404 whose body merely echoes the request path back
	// (task 11 review, minor: the first version of this test discarded
	// the body entirely, so "neither returned 200" could not distinguish
	// those two cases).
	const maxBodySnippet = 300
	bodySnippet := func(body io.Reader) string {
		buf := make([]byte, maxBodySnippet)
		n, _ := io.ReadFull(body, buf)
		return string(buf[:n])
	}

	probe := func(path string) (status int, contentType, snippet string) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(email+":"+token)))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("V-5: request to %s failed: %v", path, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Content-Type"), bodySnippet(resp.Body)
	}

	withWiki := "/wiki/api/v2/spaces?limit=1"
	withoutWiki := "/api/v2/spaces?limit=1"

	statusWith, ctWith, bodyWith := probe(withWiki)
	t.Logf("V-5 OBSERVATION: %s%s -> status=%d content-type=%q body(first %d bytes)=%q", base, withWiki, statusWith, ctWith, maxBodySnippet, bodyWith)

	statusWithout, ctWithout, bodyWithout := probe(withoutWiki)
	t.Logf("V-5 OBSERVATION: %s%s -> status=%d content-type=%q body(first %d bytes)=%q", base, withoutWiki, statusWithout, ctWithout, maxBodySnippet, bodyWithout)

	switch {
	case statusWith == http.StatusOK && statusWithout != http.StatusOK:
		t.Log("V-5 OBSERVATION: the /wiki-prefixed path succeeds and the bare path does not — confluencePath's current unconditional /wiki is correct.")
	case statusWithout == http.StatusOK && statusWith != http.StatusOK:
		t.Log("V-5 OBSERVATION: the bare /api/v2 path succeeds and the /wiki-prefixed path does not — confluencePath needs to drop /wiki under the gateway base.")
	case statusWith == http.StatusOK && statusWithout == http.StatusOK:
		t.Log("V-5 OBSERVATION: both paths succeed under the gateway base — the gateway is tolerant of the /wiki prefix either way.")
	default:
		t.Logf("V-5 OBSERVATION: neither path returned 200 (with=%d, without=%d) — read the logged body snippets above: a real scope/permission error body (e.g. Confluence's {\"errors\":[...]} shape, spec §2.4 form 2) means the path routed correctly and this is an auth/scope problem unrelated to /wiki; a body that just echoes the request path back is the original inconclusive case V-5 exists to kill.", statusWith, statusWithout)
	}
	if strings.Contains(ctWith, "json") {
		t.Log("V-5 OBSERVATION: the /wiki path's response is JSON, not an HTML echo, so this is a real routing answer rather than the earlier inconclusive 404.")
	}
}
