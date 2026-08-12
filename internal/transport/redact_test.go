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

// TestRedactMasksAQuotedAuthorizationHeader is final review M-2: a header
// rendered inside a JSON document or a Go map dump reads
// `"Authorization": "Basic …"`, where the colon follows the closing quote.
// The pattern used to require the colon immediately after the name, so the
// one shape a debug dump produces walked through untouched.
func TestRedactMasksAQuotedAuthorizationHeader(t *testing.T) {
	const value = "Basic dW5yZWdpc3RlcmVkOmNyZWRlbnRpYWw="
	got := Redact(`{"Authorization": "` + value + `"}`)
	if strings.Contains(got, value) {
		t.Fatalf("a quoted Authorization header leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction marker, got %q", got)
	}
}

// TestRedactSecretsLeavesEverythingButTheSecretAlone is why response bodies
// go through RedactSecrets rather than Redact (final review I-2). The
// Authorization pattern matches to the end of the line by design, which is
// right for a header and would blank the remainder of a compact JSON
// document that merely mentions the word.
func TestRedactSecretsLeavesEverythingButTheSecretAlone(t *testing.T) {
	const secret = "SECRET-IN-A-BODY-1234567890"
	RegisterSecret(secret)
	body := `{"authorization":"` + secret + `","summary":"the rest of the document","id":42}`

	got := RedactSecrets(body)
	if strings.Contains(got, secret) {
		t.Fatalf("the secret survived in the body: %q", got)
	}
	for _, keep := range []string{"the rest of the document", `"id":42`} {
		if !strings.Contains(got, keep) {
			t.Fatalf("RedactSecrets ate %q, which is not a secret: %q", keep, got)
		}
	}
	// And the contrast that makes the choice load-bearing.
	if strings.Contains(Redact(body), "the rest of the document") {
		t.Fatal("Redact is expected to eat the rest of the line; if it stops doing that, bodies could use it")
	}
}

// TestRedactWriterMasksWhatIsWrittenThroughIt pins the wrapper `atl api`'s
// output path is built from (final review I-2).
func TestRedactWriterMasksWhatIsWrittenThroughIt(t *testing.T) {
	const secret = "SECRET-THROUGH-THE-WRITER-99999"
	RegisterSecret(secret)
	var buf strings.Builder
	w := RedactWriter(&buf)

	payload := []byte("before " + secret + " after")
	n, err := w.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	// The caller must be told its whole buffer was taken: a short count is
	// how io.Writer reports failure, and callers like json.Encoder abort on
	// it.
	if n != len(payload) {
		t.Fatalf("Write returned %d, want %d", n, len(payload))
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatalf("the writer let a registered secret through: %q", buf.String())
	}
	if !strings.Contains(buf.String(), "before ") || !strings.Contains(buf.String(), " after") {
		t.Fatalf("the writer mangled the surrounding output: %q", buf.String())
	}
}

// TestOverlappingSecretsMaskTheLongestFirst is the aligning-email case. A
// Basic-auth credential is base64(email + ":" + token); when len(email)+1
// is a multiple of three, base64 encodes the token part at the same
// alignment it would on its own, so the combined value *contains*
// base64(token) verbatim.
//
// Registration order puts the shorter one first (internal/cmd's target.go
// registers the token as it leaves the store, internal/auth's NewAPIToken
// registers the combined form afterwards), so replacing in that order
// destroyed the longer match and left the base64-encoded account email on
// screen: "Basic bWVAZXhhbXBsZS5jb206[REDACTED]".
func TestOverlappingSecretsMaskTheLongestFirst(t *testing.T) {
	const email = "me@example.com" // len 14, so (14+1)%3 == 0: the alignment that overlaps
	const token = "an-api-token-long-enough-to-mask"
	if (len(email)+1)%3 != 0 {
		t.Fatalf("this fixture only exercises the defect when the email aligns; len(%q)+1 = %d", email, len(email)+1)
	}
	credential := base64.StdEncoding.EncodeToString([]byte(email + ":" + token))
	if !strings.Contains(credential, base64.StdEncoding.EncodeToString([]byte(token))) {
		t.Fatal("the fixture is meant to have one registered secret contain the other")
	}

	// Registered in the order the real code registers them.
	RegisterSecret(token)
	RegisterSecret(email + ":" + token)

	got := RedactSecrets("Authorization: Basic " + credential)
	if got != "Authorization: Basic [REDACTED]" {
		t.Fatalf("RedactSecrets = %q; the whole credential must go, not the part that happened to be registered first", got)
	}
	if strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(email))[:8]) {
		t.Fatalf("the account email survived redaction: %q", got)
	}
}
