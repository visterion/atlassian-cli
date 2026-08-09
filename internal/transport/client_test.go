package transport

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRedirectDropsAuthorizationOnHostChange(t *testing.T) {
	var gotAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer src.Close()

	c := New(Options{Allowlist: allowAll{}, Timeout: 5 * time.Second})
	req, _ := http.NewRequest("GET", src.URL, nil)
	req.Header.Set("Authorization", "Basic secret")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotAuth != "" {
		t.Fatalf("Authorization header survived a host change: %q", gotAuth)
	}
}

func TestUnauthenticatedRequestFollowsNoRedirect(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://id.atlassian.com/login", http.StatusFound)
	}))
	defer src.Close()

	c := New(Options{Allowlist: allowAll{}, Timeout: 5 * time.Second})
	req, _ := http.NewRequest("GET", src.URL, nil) // no Authorization header
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect was followed; got status %d, want 302", resp.StatusCode)
	}
}

type allowAll struct{}

func (allowAll) Allows(string) bool { return true }
