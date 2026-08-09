package transport

import (
	"strings"
	"sync"
)

const minSecretLen = 8

var (
	mu      sync.RWMutex
	secrets []string
)

// RegisterSecret marks a value for masking in every output path, including
// error messages and panics (spec §4.5). Values shorter than minSecretLen are
// ignored: masking them would corrupt unrelated text.
func RegisterSecret(s string) {
	if len(s) < minSecretLen {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	secrets = append(secrets, s)
}

func Redact(s string) string {
	mu.RLock()
	defer mu.RUnlock()
	for _, sec := range secrets {
		s = strings.ReplaceAll(s, sec, "[REDACTED]")
	}
	return s
}
