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

	got, err := FetchCloudID(context.Background(), srv.Client(), strings.TrimPrefix(srv.URL, "http://"), srv.URL)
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

	_, err := FetchCloudID(context.Background(), srv.Client(), "acme", srv.URL)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "--cloud-id") {
		t.Fatalf("the error must name the manual way out, got: %v", err)
	}
}
