package transport

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"time"
)

// maxRetryAfter caps how long a Retry-After header may park the CLI. A
// server (or a proxy in front of it) asking for eight hours must not hang
// an interactive command; one minute is already longer than any Atlassian
// rate-limit window worth waiting out inside a single invocation, and
// beyond it the honest answer to the user is the 429 itself.
const maxRetryAfter = 60 * time.Second

const (
	// defaultMaxAttempts counts the first try, so this is one attempt plus
	// three retries. Bounded on purpose (spec §4.5: "begrenztes Retry"):
	// pagination can issue a hundred page requests, and an unbounded retry
	// per page turns a rate-limited run into an unkillable one.
	defaultMaxAttempts = 4
	// defaultBaseBackoff is doubled per attempt: 500ms, 1s, 2s, ... before
	// jitter. Without a Retry-After header this is the whole schedule.
	defaultBaseBackoff = 500 * time.Millisecond
	// defaultMaxBackoff caps the exponential growth independently of
	// maxRetryAfter, which only bounds what the *server* asks for.
	defaultMaxBackoff = 8 * time.Second
)

// parseRetryAfter understands both forms RFC 9110 allows: delta-seconds and an
// HTTP-date. Absurd values are capped so a hostile or buggy server cannot park
// the CLI for hours. The second return value reports whether the value had to
// be capped, so the caller can say so instead of silently waiting a different
// time than the server asked for.
func parseRetryAfter(h http.Header, now time.Time) (d time.Duration, capped bool, ok bool) {
	v := h.Get("Retry-After")
	if v == "" {
		return 0, false, false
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
			return maxRetryAfter, true, true
		}
		return time.Duration(secs) * time.Second, false, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		if d > maxRetryAfter {
			return maxRetryAfter, true, true
		}
		return d, false, true
	}
	return 0, false, false
}

// retryableStatus lists the statuses worth a second attempt. 501 and 505 are
// deliberately absent although they are 5xx: both are permanent statements
// about what the server can do, so retrying only spends the user's time.
func retryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	}
	return false
}

// methodRetryable decides the *safety* half of the question, separately from
// the replayability half below.
//
// A 429 is the server refusing to process the request at all -- the rate
// limiter answers before the handler runs -- so replaying it cannot duplicate
// an effect, whatever the method. That is what keeps Jira's cursor pagination
// working: POST /rest/api/3/search/jql carries the cursor in its body and is
// exactly the call a rate limit hits.
//
// A 5xx is the opposite: the server may well have executed the request and
// then failed to say so. Replaying a POST there can create a second issue or
// a second comment, and nothing in the response distinguishes the two cases.
// So 5xx is retried only for the methods RFC 9110 defines as idempotent.
func methodRetryable(method string, status int) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// replayable reports whether the request's body can be produced a second
// time. A body that was already consumed by the failed attempt cannot be
// re-sent, and sending a *truncated* one would be worse than not retrying:
// a paginated POST would silently request the wrong page.
func replayable(req *http.Request) bool {
	return req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
}

// retryTransport implements spec §4.5's "begrenztes Retry mit exponentiellem
// Backoff für 429/5xx". It wraps hostCheckingTransport rather than replacing
// it, so every retried attempt is host-checked again.
type retryTransport struct {
	base        http.RoundTripper
	maxAttempts int
	baseBackoff time.Duration
	maxBackoff  time.Duration

	// The following are injection points for the tests; nil means the real
	// implementation. Keeping them on the struct rather than in Options is
	// deliberate: they are not knobs any caller of New should turn.
	sleep  func(ctx context.Context, d time.Duration) error
	now    func() time.Time
	jitter func(d time.Duration) time.Duration
	warnf  func(format string, args ...any)
}

func newRetryTransport(base http.RoundTripper) *retryTransport {
	return &retryTransport{
		base:        base,
		maxAttempts: defaultMaxAttempts,
		baseBackoff: defaultBaseBackoff,
		maxBackoff:  defaultMaxBackoff,
	}
}

func (t *retryTransport) nowFn() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *retryTransport) warn(format string, args ...any) {
	if t.warnf != nil {
		t.warnf(format, args...)
		return
	}
	fmt.Fprintf(os.Stderr, "atl: "+format+"\n", args...)
}

func (t *retryTransport) sleepFn(ctx context.Context, d time.Duration) error {
	if t.sleep != nil {
		return t.sleep(ctx, d)
	}
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		// Ctrl-C during a backoff must abort the command, not be slept
		// through. ctx.Err() is returned unwrapped so errors.Is finds
		// context.Canceled through http.Client's *url.Error and the run
		// exits 2 rather than 1 (internal/cli/errors.go, spec §3.4).
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// fullJitter spreads the retry over (d/2, d]. Two atl runs started by the
// same CI matrix would otherwise retry in lockstep and re-collide.
func (t *retryTransport) jitterFn(d time.Duration) time.Duration {
	if t.jitter != nil {
		return t.jitter(d)
	}
	if d <= 0 {
		return 0
	}
	half := d / 2
	// #nosec G404 -- backoff spreading, not a security decision.
	return half + time.Duration(rand.Int63n(int64(half)+1))
}

// backoffFor returns the wait before attempt+1. Retry-After wins over the
// exponential schedule when the server sent one: it is the server telling us
// when its window reopens, and guessing shorter only earns another 429.
func (t *retryTransport) backoffFor(attempt int, resp *http.Response) time.Duration {
	if d, capped, ok := parseRetryAfter(resp.Header, t.nowFn()); ok {
		if capped {
			t.warn("server asked to wait longer than %s after HTTP %d; waiting %s instead", maxRetryAfter, resp.StatusCode, maxRetryAfter)
		}
		return d
	}
	d := t.baseBackoff << (attempt - 1)
	if d > t.maxBackoff || d <= 0 { // d <= 0 catches the shift overflowing
		d = t.maxBackoff
	}
	return t.jitterFn(d)
}

// RoundTrip retries 429 and the transient 5xx statuses, bounded by
// maxAttempts, honouring Retry-After in both RFC 9110 forms.
//
// Two things it deliberately does not do. Transport-level errors (connection
// reset, TLS failure) are not retried: at this layer they are indistinguishable
// from a request that reached the server and was executed, and the host-check
// refusal from hostCheckingTransport is an error too -- retrying that one
// would repeat a refusal three more times. And the response of a discarded
// attempt is drained and closed, so the connection returns to the pool
// instead of being leaked once per retry.
func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	canReplay := replayable(req)

	for attempt := 1; ; attempt++ {
		// A RoundTripper must not modify the request it was given, and
		// attempt 2 needs a fresh body anyway.
		attemptReq := req
		if attempt > 1 {
			var err error
			if attemptReq, err = rewind(req); err != nil {
				return nil, fmt.Errorf("cannot retry %s %s: %w", req.Method, req.URL.Redacted(), err)
			}
		}

		resp, err := t.base.RoundTrip(attemptReq)
		if err != nil || !retryableStatus(resp.StatusCode) {
			return resp, err
		}

		switch {
		case attempt >= t.maxAttempts:
			t.warn("HTTP %d from %s after %d attempts; giving up", resp.StatusCode, req.URL.Hostname(), attempt)
			return resp, nil
		case !canReplay:
			t.warn("HTTP %d from %s, but the %s request body cannot be sent again; not retrying", resp.StatusCode, req.URL.Hostname(), req.Method)
			return resp, nil
		case !methodRetryable(req.Method, resp.StatusCode):
			t.warn("HTTP %d from %s; not retrying a %s request, which may already have taken effect", resp.StatusCode, req.URL.Hostname(), req.Method)
			return resp, nil
		}

		delay := t.backoffFor(attempt, resp)
		if deadline, ok := ctx.Deadline(); ok && t.nowFn().Add(delay).After(deadline) {
			// Sleeping past the request budget would turn a reportable
			// "429 Too Many Requests" into an unhelpful "context deadline
			// exceeded". Hand the status back instead; --timeout is the
			// knob for waiting longer.
			t.warn("HTTP %d from %s; the %s wait does not fit in the remaining request budget, not retrying", resp.StatusCode, req.URL.Hostname(), delay)
			return resp, nil
		}

		drain(resp)
		if err := t.sleepFn(ctx, delay); err != nil {
			return nil, err
		}
	}
}

// rewind clones a request with a fresh body. Callers must have checked
// replayable first; the GetBody check here is the belt to that braces.
func rewind(req *http.Request) (*http.Request, error) {
	clone := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return clone, nil
	}
	if req.GetBody == nil {
		return nil, fmt.Errorf("request body is not replayable")
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	clone.Body = body
	return clone, nil
}

// drain reads (a bounded amount of) the discarded response so the underlying
// connection can be reused for the retry rather than being torn down.
func drain(resp *http.Response) {
	if resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}
