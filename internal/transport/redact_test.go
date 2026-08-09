package transport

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
