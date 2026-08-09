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
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		if d < 0 {
			d = 0
		}
		return d, true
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
