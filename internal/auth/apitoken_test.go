package auth

import (
	"net/http"
	"testing"
)

func TestAPITokenAppliesExactBasicAuthHeader(t *testing.T) {
	a := NewAPIToken("a@b.c", "tok")
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(req); err != nil {
		t.Fatal(err)
	}
	// base64("a@b.c:tok") == "YUBiLmM6dG9r", verified independently of the
	// implementation so the test fails if the encoding or the "email:token"
	// order regresses.
	const want = "Basic YUBiLmM6dG9r"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
	if a.Kind() != "api-token" {
		t.Fatalf("Kind() = %q, want api-token", a.Kind())
	}
}
