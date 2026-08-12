package product

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchCloudIDFromTenantInfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_edge/tenant_info" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"cloudId":"fff89a1a-52c8-11e5-91b2-3c15c2bd8caa"}`))
	}))
	defer srv.Close()

	got, err := FetchCloudID(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got != "fff89a1a-52c8-11e5-91b2-3c15c2bd8caa" {
		t.Fatalf("cloudId = %q", got)
	}
}

func TestFetchCloudIDNonJSONIsItsOwnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusFound)
		w.Write([]byte("<html>login</html>"))
	}))
	defer srv.Close()

	_, err := FetchCloudID(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "--cloud-id") {
		t.Fatalf("the error must name the manual way out, got: %v", err)
	}
}

// TestFetchCloudID200WithHTMLBodyIsRejected is the failure mode V-8 is
// specifically about: a reverse proxy in front of a custom-domain or
// SSO-enforced site answering 200 with an HTML error page instead of a
// redirect. A guard checking only the status code would let this through
// (I-1).
func TestFetchCloudID200WithHTMLBodyIsRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html>not tenant_info</html>"))
	}))
	defer srv.Close()

	_, err := FetchCloudID(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("a 200 with an HTML body must be rejected, not treated as success")
	}
	if !strings.Contains(err.Error(), "--cloud-id") {
		t.Fatalf("the error must name the manual way out, got: %v", err)
	}
}

// TestFetchCloudIDRejectsMislabeledContentType isolates the Content-Type
// check from the JSON-parse check: the body below is valid, well-formed JSON
// with a real cloudId, so json.Unmarshal would happily succeed and the test
// would pass even with the Content-Type check deleted, UNLESS the
// Content-Type check runs first and rejects the mislabeled response on its
// own. This is the case an HTML-body test cannot exercise, because a broken
// body already fails at the JSON-parse step regardless of Content-Type.
func TestFetchCloudIDRejectsMislabeledContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"cloudId":"fff89a1a-52c8-11e5-91b2-3c15c2bd8caa"}`))
	}))
	defer srv.Close()

	got, err := FetchCloudID(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatalf("a 200 response mislabeled as text/html must be rejected even with a well-formed JSON body; got cloud id %q", got)
	}
}

// TestFetchCloudIDEmptyCloudIDInJSONIsError covers the untested branch where
// the body parses as JSON but carries no cloudId field (I-1).
func TestFetchCloudIDEmptyCloudIDInJSONIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	_, err := FetchCloudID(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("a 200 JSON body with no cloudId must be an error")
	}
	if !strings.Contains(err.Error(), "--cloud-id") {
		t.Fatalf("the error must name the manual way out, got: %v", err)
	}
}

// TestFetchCloudIDDoesNotFollowRedirect proves the redirect guard is a
// property of FetchCloudID itself, not an accident of the client passed in
// (I-2). client here is a stock *http.Client that follows redirects by
// default -- if FetchCloudID relied on the caller's CheckRedirect, this test
// would return the other server's cloud id instead of erroring.
func TestFetchCloudIDDoesNotFollowRedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"cloudId":"wrong-tenant-id"}`))
	}))
	defer other.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/_edge/tenant_info", http.StatusFound)
	}))
	defer srv.Close()

	client := &http.Client{} // stock client: follows redirects by default

	got, err := FetchCloudID(context.Background(), client, srv.URL)
	if err == nil {
		t.Fatalf("expected an error; got cloud id %q from a redirect that must not be followed", got)
	}
}

// TestFetchCloudIDRejectsA302ThatLooksLikeAnAnswer pins final review X-11.
// checkTenantInfoResponse's status guard survived deletion with a green
// suite: every existing case that exercised a non-200 also carried a
// non-JSON content type, so the content-type guard on the next line
// answered for both. A redirect that carries `Content-Type:
// application/json` and a parseable body -- an SSO front door or a CDN
// error page is free to do exactly that -- would then have been accepted
// as a tenant_info answer, and atl would have recorded whatever cloudId a
// host it did not intend to trust returned.
func TestFetchCloudIDRejectsA302ThatLooksLikeAnAnswer(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", "https://id.atlassian.com/login")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"cloudId":"not-this-tenant"}`))
		}))

		got, err := FetchCloudID(context.Background(), srv.Client(), srv.URL)
		srv.Close()
		if err == nil {
			t.Fatalf("HTTP %d with a JSON content type was accepted as a tenant_info answer: cloud id %q", status, got)
		}
		if !strings.Contains(err.Error(), "instead of 200") {
			t.Fatalf("HTTP %d must be refused on its status, not on its body: %v", status, err)
		}
	}
}
