package transport

import (
	"net/http"
	"testing"
	"time"
)

func TestRetryAfterParsing(t *testing.T) {
	cases := []struct {
		header string
		want   time.Duration
		ok     bool
	}{
		{"5", 5 * time.Second, true},
		{"0", 0, true},
		{"-5", 0, true},                              // negative delta-seconds clamp to 0, not an error
		{"99999", maxRetryAfter, true},               // absurd values are capped
		{"9223372036854775807", maxRetryAfter, true}, // overflow must not wrap to 0 (I-3)
		{"", 0, false},
		{"garbage", 0, false},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.header != "" {
			h.Set("Retry-After", c.header)
		}
		got, _, ok := parseRetryAfter(h, time.Now())
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseRetryAfter(%q) = %v,%v want %v,%v", c.header, got, ok, c.want, c.ok)
		}
	}
}

func TestRetryAfterHTTPDate(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	h := http.Header{}
	h.Set("Retry-After", now.Add(30*time.Second).Format(http.TimeFormat))
	got, _, ok := parseRetryAfter(h, now)
	if !ok || got < 29*time.Second || got > 31*time.Second {
		t.Fatalf("HTTP-date form not handled: %v %v", got, ok)
	}
}

// TestRetryAfterPastHTTPDate guards the "one hour in the past" case (I-4): an
// already-elapsed HTTP-date must clamp to 0, not go negative.
func TestRetryAfterPastHTTPDate(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	h := http.Header{}
	h.Set("Retry-After", now.Add(-1*time.Hour).Format(http.TimeFormat))
	got, _, ok := parseRetryAfter(h, now)
	if !ok || got != 0 {
		t.Fatalf("a past HTTP-date must clamp to 0: got %v,%v", got, ok)
	}
}

// TestRetryAfterFarFutureHTTPDate guards the "24 hours in the future" case
// (I-4): a far-future HTTP-date must be capped at maxRetryAfter, not park the
// CLI for a day.
func TestRetryAfterFarFutureHTTPDate(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	h := http.Header{}
	h.Set("Retry-After", now.Add(24*time.Hour).Format(http.TimeFormat))
	got, _, ok := parseRetryAfter(h, now)
	if !ok || got != maxRetryAfter {
		t.Fatalf("a far-future HTTP-date must be capped at maxRetryAfter: got %v,%v", got, ok)
	}
}
