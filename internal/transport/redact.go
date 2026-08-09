package transport

import (
	"encoding/base64"
	"regexp"
	"strings"
	"sync"
)

const minSecretLen = 8

var (
	mu      sync.RWMutex
	secrets []string
)

// authHeaderPattern is a last-resort scrub for the Authorization header. It
// runs regardless of which secrets were registered, because Basic auth
// transmits base64(email:token): the token bytes never appear as a literal
// substring of the header value, so exact-match masking alone cannot catch
// it (spec §4.5, I-1). Matches to the end of the line/string, deliberately
// erring on the side of over-redaction.
var authHeaderPattern = regexp.MustCompile(`(?i)(authorization:\s*).*`)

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
	secrets = append(secrets, s, base64.StdEncoding.EncodeToString([]byte(s)))
}

func Redact(s string) string {
	mu.RLock()
	for _, sec := range secrets {
		s = strings.ReplaceAll(s, sec, "[REDACTED]")
	}
	mu.RUnlock()
	return authHeaderPattern.ReplaceAllString(s, "${1}[REDACTED]")
}
