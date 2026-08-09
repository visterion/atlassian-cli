package transport

import (
	"net/http"
	"strconv"
	"time"
)

const maxRetryAfter = 60 * time.Second

// parseRetryAfter understands both forms RFC 9110 allows: delta-seconds and an
// HTTP-date. Absurd values are capped so a hostile or buggy server cannot park
// the CLI for hours.
func parseRetryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	v := h.Get("Retry-After")
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		// Clamp before multiplying by time.Second: for large secs the
		// multiplication overflows int64 and wraps negative, which would
		// slip past a post-multiplication cap check and clamp to 0 instead
		// of maxRetryAfter -- the opposite of the intended safety margin.
		if secs < 0 {
			secs = 0
		}
		if secs > int(maxRetryAfter/time.Second) {
			return maxRetryAfter, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	return 0, false
}
