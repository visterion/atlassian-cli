package transport

import (
	"encoding/base64"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// MinSecretLen is the shortest value Redact will mask. Below it, masking
// does more harm than good: a five-character secret is indistinguishable
// from an ordinary word or an issue key in the surrounding text, and
// replacing every occurrence would corrupt output that has nothing to do
// with the credential.
//
// It is exported because the honest response to "this secret is too short
// to mask" is to refuse the secret, not to print it (final review I-3).
// Callers that accept a credential from a human, a file or a broker check
// Maskable and fail closed; see internal/auth/exec.go's validateToken.
const MinSecretLen = 8

const minSecretLen = MinSecretLen

var (
	mu sync.RWMutex
	// secrets is the masking list; seen deduplicates it. Registration
	// happens wherever a credential enters the process, which for a
	// long-running paginated command means the same value arriving many
	// times — without the set, Redact's cost would grow with the number of
	// requests rather than with the number of distinct secrets.
	secrets []string
	seen    = map[string]bool{}
)

// authHeaderPattern is a last-resort scrub for the Authorization header. It
// runs regardless of which secrets were registered, because Basic auth
// transmits base64(email:token): the token bytes never appear as a literal
// substring of the header value, so exact-match masking alone cannot catch
// it (spec §4.5, I-1). Matches to the end of the line/string, deliberately
// erring on the side of over-redaction.
//
// The optional quote before the colon is final review M-2: a header
// rendered as part of a JSON or Go-map dump reads `"Authorization": "Basic
// …"`, and the colon follows the quote rather than the header name, so the
// pattern missed exactly the form a debug dump produces. It matters now
// that `atl api -i` runs its header lines through Redact (I-2).
var authHeaderPattern = regexp.MustCompile(`(?i)(authorization"?\s*:\s*).*`)

// RegisterSecret marks a value for masking in every output path, including
// error messages and panics (spec §4.5). Values shorter than minSecretLen are
// ignored: masking them would corrupt unrelated text. The base64 encoding of
// the secret is registered alongside the raw value, because some
// Authorization schemes carry only the encoded form (e.g. a bare token
// base64-encoded without an accompanying username).
func RegisterSecret(s string) {
	if len(s) < minSecretLen {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	added := false
	for _, v := range []string{s, base64.StdEncoding.EncodeToString([]byte(s))} {
		if seen[v] {
			continue
		}
		seen[v] = true
		secrets = append(secrets, v)
		added = true
	}
	if added {
		// Longest first, not registration order (final review, closing
		// round). One registered secret can contain another: Basic auth
		// carries base64(email + ":" + token), and whenever len(email)+1 is
		// a multiple of three that value contains base64(token) verbatim.
		// internal/cmd's target.go registers the token (and its base64
		// form) before internal/auth's NewAPIToken registers the combined
		// one, so in registration order the shorter value was replaced
		// first, its "[REDACTED]" broke up the longer match, and the
		// base64-encoded *account email* stayed on screen:
		//   Basic bWVAZXhhbXBsZS5jb206[REDACTED]
		// No token bytes escaped, but the header is not what it claims to
		// be either. Replacing the longest match first cannot have that
		// effect: a value that contains another is always tried first.
		sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	}
}

// Maskable reports whether a value is long enough for Redact to mask.
func Maskable(s string) bool { return len(s) >= minSecretLen }

func Redact(s string) string {
	return authHeaderPattern.ReplaceAllString(RedactSecrets(s), "${1}[REDACTED]")
}

// RedactSecrets masks registered secrets only, without the
// Authorization-header pattern. It is what response *payloads* go through
// (final review I-2): the header pattern deliberately eats everything to
// the end of the line, which is right for a header line and destructive for
// a body — a compact JSON document is one line, so a field named
// "authorization" anywhere in it would blank the rest of the response.
// Exact-match masking has no such reach: it can only remove a value that is
// a credential, which is precisely what must not be printed.
func RedactSecrets(s string) string {
	mu.RLock()
	defer mu.RUnlock()
	for _, sec := range secrets {
		s = strings.ReplaceAll(s, sec, "[REDACTED]")
	}
	return s
}

// RedactWriter wraps w so that everything written through it has registered
// secrets masked (final review I-2). It exists so the answer to "does this
// output path redact?" is a property of the writer rather than of every
// call site that ever writes to it: `atl api -i` printed response headers
// straight through, and a server or proxy that reflects the Authorization
// header put the credential on stdout.
//
// The honest limit: masking is per Write call, so a secret split across two
// writes is not seen. Everything atl writes here is a whole document or a
// whole header line, and a body is never streamed in fragments.
func RedactWriter(w io.Writer) io.Writer { return redactingWriter{w} }

type redactingWriter struct{ w io.Writer }

func (r redactingWriter) Write(p []byte) (int, error) {
	out := RedactSecrets(string(p))
	if _, err := io.WriteString(r.w, out); err != nil {
		return 0, err
	}
	// The caller is told its whole buffer was consumed, which it was: the
	// byte count of the *masked* form is not the caller's business and a
	// short count would read as an error (io.Writer's contract).
	return len(p), nil
}
