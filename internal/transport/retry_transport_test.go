package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// recorder wires a retryTransport to a real httptest server while replacing
// the two things a test must not actually do: sleeping, and reading the wall
// clock. Every honoured backoff lands in slept, every diagnostic in warnings,
// so a retry that silently did nothing is observable as an empty slice rather
// than as a passing test.
type recorder struct {
	tr       *retryTransport
	slept    []time.Duration
	warnings []string
	now      time.Time
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	r := &recorder{now: time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)}
	r.tr = newRetryTransport(http.DefaultTransport)
	r.tr.now = func() time.Time { return r.now }
	r.tr.jitter = func(d time.Duration) time.Duration { return d } // deterministic schedule
	r.tr.sleep = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.slept = append(r.slept, d)
		r.now = r.now.Add(d)
		return nil
	}
	r.tr.warnf = func(format string, args ...any) {
		r.warnings = append(r.warnings, fmt.Sprintf(format, args...))
	}
	return r
}

func (r *recorder) do(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	resp, err := r.tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (r *recorder) warnedAbout(substr string) bool {
	for _, w := range r.warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}

// statusServer answers with the given statuses in order, repeating the last
// one, and counts the requests it saw.
func statusServer(t *testing.T, header func(int) http.Header, statuses ...int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		i := int(n.Add(1)) - 1
		if i >= len(statuses) {
			i = len(statuses) - 1
		}
		if header != nil {
			for k, vs := range header(i) {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
		}
		w.WriteHeader(statuses[i])
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func retryAfter(v string) func(int) http.Header {
	return func(i int) http.Header {
		h := http.Header{}
		if i == 0 {
			h.Set("Retry-After", v)
		}
		return h
	}
}

// TestRetry_429_RespectsRetryAfter is the test named in spec §7. It covers
// all three forms the spec calls out: delta-seconds, HTTP-date, and an absurd
// value that must be capped rather than obeyed.
func TestRetry_429_RespectsRetryAfter(t *testing.T) {
	base := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name        string
		header      string
		want        time.Duration
		wantCapNote bool
	}{
		{name: "delta-seconds", header: "7", want: 7 * time.Second},
		{name: "http-date", header: base.Add(12 * time.Second).Format(http.TimeFormat), want: 12 * time.Second},
		{name: "absurd delta-seconds is capped", header: "28800", want: maxRetryAfter, wantCapNote: true},
		{name: "absurd http-date is capped", header: base.Add(8 * time.Hour).Format(http.TimeFormat), want: maxRetryAfter, wantCapNote: true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, n := statusServer(t, retryAfter(c.header), http.StatusTooManyRequests, http.StatusOK)
			r := newRecorder(t)
			r.now = base

			req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp := r.do(t, req)

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200: the 429 was never retried", resp.StatusCode)
			}
			if got := n.Load(); got != 2 {
				t.Fatalf("server saw %d requests, want 2", got)
			}
			if len(r.slept) != 1 || r.slept[0] != c.want {
				t.Fatalf("backoff = %v, want exactly [%v]: Retry-After was not respected", r.slept, c.want)
			}
			if got := r.warnedAbout("asked to wait longer"); got != c.wantCapNote {
				t.Fatalf("cap notice = %v, want %v (warnings: %v)", got, c.wantCapNote, r.warnings)
			}
		})
	}
}

// TestRetry_5xx_ExponentialBackoff pins the schedule itself: without a
// Retry-After header the waits double from the base delay.
func TestRetry_5xx_ExponentialBackoff(t *testing.T) {
	srv, n := statusServer(t, nil, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusOK)
	r := newRecorder(t)

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp := r.do(t, req)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := n.Load(); got != 3 {
		t.Fatalf("server saw %d requests, want 3", got)
	}
	want := []time.Duration{defaultBaseBackoff, 2 * defaultBaseBackoff}
	if len(r.slept) != len(want) {
		t.Fatalf("backoffs = %v, want %v", r.slept, want)
	}
	for i := range want {
		if r.slept[i] != want[i] {
			t.Fatalf("backoffs = %v, want %v", r.slept, want)
		}
	}
}

// TestRetry_PermanentStatusesAreNotRetried guards the other direction: a
// retry loop that retried everything would be just as wrong as none at all.
func TestRetry_PermanentStatusesAreNotRetried(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusNotImplemented} {
		srv, n := statusServer(t, nil, status, http.StatusOK)
		r := newRecorder(t)
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		resp := r.do(t, req)
		if resp.StatusCode != status {
			t.Fatalf("status %d was retried away into %d", status, resp.StatusCode)
		}
		if got := n.Load(); got != 1 {
			t.Fatalf("status %d: server saw %d requests, want 1", status, got)
		}
		if len(r.slept) != 0 {
			t.Fatalf("status %d: slept %v, want none", status, r.slept)
		}
	}
}

// TestRetry_AttemptCap proves the retry is bounded: a server that is down for
// good must not keep the CLI going forever.
func TestRetry_AttemptCap(t *testing.T) {
	srv, n := statusServer(t, nil, http.StatusServiceUnavailable)
	r := newRecorder(t)

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp := r.do(t, req)

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 handed back after the cap", resp.StatusCode)
	}
	if got := int(n.Load()); got != defaultMaxAttempts {
		t.Fatalf("server saw %d requests, want %d", got, defaultMaxAttempts)
	}
	if len(r.slept) != defaultMaxAttempts-1 {
		t.Fatalf("slept %v, want %d backoffs", r.slept, defaultMaxAttempts-1)
	}
	if !r.warnedAbout("giving up") {
		t.Fatalf("giving up was not reported: %v", r.warnings)
	}
}

// TestRetry_POST_429_ReplaysTheSameBody is the pagination case: Jira's cursor
// travels in the POST body of search/jql, so a replay must send byte-identical
// content, not an empty or truncated body.
func TestRetry_POST_429_ReplaysTheSameBody(t *testing.T) {
	var bodies []string
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		bodies = append(bodies, string(b))
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	const payload = `{"nextPageToken":"abc123","maxResults":50}`
	r := newRecorder(t)
	req, err := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader([]byte(payload)))
	if err != nil {
		t.Fatal(err)
	}
	resp := r.do(t, req)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: a rate-limited page request was not retried", resp.StatusCode)
	}
	if len(bodies) != 2 || bodies[0] != payload || bodies[1] != payload {
		t.Fatalf("bodies = %q, want the cursor payload twice", bodies)
	}
	if len(r.slept) != 1 || r.slept[0] != 3*time.Second {
		t.Fatalf("backoff = %v, want [3s]", r.slept)
	}
}

// TestRetry_POST_5xx_IsNotRetried is the safety half: a 5xx may mean the
// server already executed the request, and replaying it could create a second
// issue. Failing is the better answer.
func TestRetry_POST_5xx_IsNotRetried(t *testing.T) {
	srv, n := statusServer(t, nil, http.StatusInternalServerError, http.StatusOK)
	r := newRecorder(t)

	req, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader([]byte(`{"summary":"x"}`)))
	resp := r.do(t, req)

	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d: a POST was replayed after a 5xx", resp.StatusCode)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("server saw %d requests, want 1", got)
	}
	if !r.warnedAbout("may already have taken effect") {
		t.Fatalf("the refusal to retry was silent: %v", r.warnings)
	}
}

// TestRetry_UnreplayableBodyIsNotRetried covers the request whose body was
// already consumed: re-sending it would send an empty body under the same
// method and URL, which is worse than the 429.
func TestRetry_UnreplayableBodyIsNotRetried(t *testing.T) {
	srv, n := statusServer(t, retryAfter("1"), http.StatusTooManyRequests, http.StatusOK)
	r := newRecorder(t)

	req, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
	// A streamed body: no GetBody, so there is no second copy of it.
	req.Body = io.NopCloser(strings.NewReader(`{"streamed":true}`))
	req.GetBody = nil
	req.ContentLength = -1

	resp := r.do(t, req)

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d: a request with a consumed body was replayed", resp.StatusCode)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("server saw %d requests, want 1", got)
	}
	if !r.warnedAbout("cannot be sent again") {
		t.Fatalf("the refusal to retry was silent: %v", r.warnings)
	}
}

// TestRetry_WaitBeyondRequestBudgetIsNotSlept: honouring a 55s Retry-After
// inside a 30s client timeout would replace a reportable 429 with "context
// deadline exceeded". The status must be handed back instead.
func TestRetry_WaitBeyondRequestBudgetIsNotSlept(t *testing.T) {
	srv, n := statusServer(t, retryAfter("55"), http.StatusTooManyRequests, http.StatusOK)
	r := newRecorder(t)
	// The fake clock has to agree with the real one here: the deadline below
	// is a real one, enforced by net/http on the request itself.
	r.now = time.Now()

	ctx, cancel := context.WithDeadline(context.Background(), r.now.Add(5*time.Second))
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp := r.do(t, req)

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want the 429 handed back", resp.StatusCode)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("server saw %d requests, want 1", got)
	}
	if len(r.slept) != 0 {
		t.Fatalf("slept %v past the request budget", r.slept)
	}
	if !r.warnedAbout("remaining request budget") {
		t.Fatalf("the skipped retry was silent: %v", r.warnings)
	}
}

// TestRetry_CancellationDuringBackoff uses the real sleep: Ctrl-C during a
// backoff must abort with context.Canceled (exit 2), not be slept through.
func TestRetry_CancellationDuringBackoff(t *testing.T) {
	srv, n := statusServer(t, retryAfter("30"), http.StatusTooManyRequests, http.StatusOK)

	tr := newRetryTransport(http.DefaultTransport)
	tr.warnf = func(string, ...any) {}

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)

	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	resp, err := tr.RoundTrip(req)
	elapsed := time.Since(start)

	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("cancellation during backoff was swallowed")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled so the run exits 2", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("the backoff slept %v past the cancellation", elapsed)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("server saw %d requests, want 1", got)
	}
}

// TestRetry_IsInstalledByNew is the wiring test: everything above exercises
// retryTransport directly, and would keep passing if New never installed it.
func TestRetry_IsInstalledByNew(t *testing.T) {
	srv, n := statusServer(t, retryAfter("0"), http.StatusTooManyRequests, http.StatusOK)

	c := New(Options{Allowlist: allowAll{}, Timeout: 10 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Authorization", "Basic secret")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: New() does not install the retry transport", resp.StatusCode)
	}
	if got := n.Load(); got != 2 {
		t.Fatalf("server saw %d requests, want 2", got)
	}
}

// TestRetry_AllowlistRefusalNeverReachesTheNetwork guards the composition of
// the two transports: adding the retry layer must not have displaced the host
// check, and a refusal must not be retried three more times either.
func TestRetry_AllowlistRefusalNeverReachesTheNetwork(t *testing.T) {
	srv, n := statusServer(t, nil, http.StatusServiceUnavailable)

	c := New(Options{Allowlist: denyAll{}, Timeout: 10 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Authorization", "Basic secret")
	if _, err := c.Do(req); err == nil {
		t.Fatal("expected the allowlist refusal")
	}
	if got := n.Load(); got != 0 {
		t.Fatalf("server saw %d requests, want 0", got)
	}
}

// TestRetry_ReusesTheConnectionBetweenAttempts makes drain() observable: a
// response body that is closed unread makes net/http tear the connection
// down, so a rate-limited pagination run would open a fresh TCP+TLS
// connection per attempt -- against the very server that just said it was
// overloaded. Counting accepted connections is the only way to see it.
func TestRetry_ReusesTheConnectionBetweenAttempts(t *testing.T) {
	var conns, requests atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if requests.Add(1) < 3 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			// A body long enough that closing it unread cannot be a no-op.
			_, _ = io.WriteString(w, strings.Repeat("rate limited. ", 200))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	r := newRecorder(t)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp := r.do(t, req)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("server saw %d requests, want 3", got)
	}
	if got := conns.Load(); got != 1 {
		t.Fatalf("server accepted %d connections for 3 attempts, want 1: the discarded responses were not drained", got)
	}
}

// TestFullJitterStaysInHalfOpenRange pins the jitter's range: a jitter that
// returned 0 would collapse the schedule to no wait at all, and one that
// returned more than d would break the maxBackoff promise.
func TestFullJitterStaysInHalfOpenRange(t *testing.T) {
	tr := newRetryTransport(http.DefaultTransport)
	const d = 4 * time.Second
	for i := 0; i < 200; i++ {
		got := tr.jitterFn(d)
		if got < d/2 || got > d {
			t.Fatalf("jitter(%v) = %v, outside [%v, %v]", d, got, d/2, d)
		}
	}
	if got := tr.jitterFn(0); got != 0 {
		t.Fatalf("jitter(0) = %v, want 0", got)
	}
}
