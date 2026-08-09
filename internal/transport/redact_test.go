package transport

import "encoding/base64"
import "strings"
import "testing"

func TestRedact(t *testing.T) {
	RegisterSecret("ATATT3xFfGF0-super-secret-value")
	in := "Authorization: Basic ATATT3xFfGF0-super-secret-value failed"
	got := Redact(in)
	if strings.Contains(got, "super-secret") {
		t.Fatalf("secret leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction marker, got %q", got)
	}
}

func TestRedactIgnoresShortStrings(t *testing.T) {
	RegisterSecret("ab")
	if Redact("about") != "about" {
		t.Fatal("short secrets must not be redacted, they cause false positives")
	}
}

// TestRedactMasksBasicAuthHeaderEvenWhenTokenIsEncoded guards I-1: Basic auth
// sends base64(email:token), so the raw token never appears as a literal
// substring of the header value and exact-match masking alone cannot catch
// it. The Authorization header must be scrubbed unconditionally.
func TestRedactMasksBasicAuthHeaderEvenWhenTokenIsEncoded(t *testing.T) {
	token := "ATATT3xFfGF0-another-secret-value"
	RegisterSecret(token)
	encoded := base64.StdEncoding.EncodeToString([]byte("user@example.com:" + token))

	in := "Authorization: Basic " + encoded
	got := Redact(in)
	if strings.Contains(got, encoded) {
		t.Fatalf("base64-encoded Authorization value leaked: %q", got)
	}
	if strings.Contains(got, token) {
		t.Fatalf("raw token leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction marker, got %q", got)
	}
}
