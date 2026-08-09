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
		{"99999", maxRetryAfter, true}, // absurd values are capped
		{"", 0, false},
		{"garbage", 0, false},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.header != "" {
			h.Set("Retry-After", c.header)
		}
		got, ok := parseRetryAfter(h, time.Now())
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseRetryAfter(%q) = %v,%v want %v,%v", c.header, got, ok, c.want, c.ok)
		}
	}
}

func TestRetryAfterHTTPDate(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	h := http.Header{}
	h.Set("Retry-After", now.Add(30*time.Second).Format(http.TimeFormat))
	got, ok := parseRetryAfter(h, now)
	if !ok || got < 29*time.Second || got > 31*time.Second {
		t.Fatalf("HTTP-date form not handled: %v %v", got, ok)
	}
}
