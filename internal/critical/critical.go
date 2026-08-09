// Package critical defers SIGINT and SIGTERM across a window in which an
// interruption would destroy the only copy of a credential.
//
// The window this exists for is spec §4.6: between redeeming a rotating
// refresh token and writing the new one back, the old token is already
// disabled and the new one exists only in memory. A process that dies in
// that gap leaves the user with no working credential at all.
//
// This package holds nothing about signals itself — it only knows "we are
// inside a window" and "something wants to cancel". internal/cli owns the
// signal channel and calls Interrupt; internal/auth wraps its
// exchange-then-persist sequence in Do. Keeping the two apart is what lets
// the low-level auth code, which cannot import the CLI, participate at all.
package critical

import (
	"fmt"
	"io"
	"sync"
)

// DeferMessage is what the user sees when a signal is held back. It names
// the escape hatch, because a CLI that appears to ignore Ctrl-C without
// saying why is indistinguishable from one that has hung.
const DeferMessage = "atl: interrupt received during a credential write and deferred until it completes; interrupt again to exit immediately (which may cost you the refresh token)"

var (
	mu      sync.Mutex
	depth   int
	pending []func()
)

// Do runs fn with cancellation deferred: any Interrupt arriving while fn
// runs is queued and applied once fn has returned, not while it is
// half-way through.
//
// Nesting is counted, so an inner section cannot release an outer one's
// deferral early.
//
// The residual risk is deliberately not closed here and must not be
// described as if it were: SIGKILL, a power cut or an OOM kill cannot be
// deferred by any process, so the exchange-then-persist gap remains fatal
// in those cases. The only thing standing behind it is Atlassian's
// documented 10-minute refresh-token reuse leeway (spec §2.1), which is a
// safety net rather than a guarantee.
func Do(fn func() error) error {
	enter()
	defer leave()
	return fn()
}

func enter() {
	mu.Lock()
	depth++
	mu.Unlock()
}

// leave decrements the nesting depth and, once the outermost section has
// been left, applies whatever was queued. The queued functions run after
// the mutex is released so a cancel func that itself calls into this
// package cannot deadlock.
func leave() {
	mu.Lock()
	depth--
	var run []func()
	if depth <= 0 {
		depth = 0
		run, pending = pending, nil
	}
	mu.Unlock()
	for _, f := range run {
		f()
	}
}

// Pending reports how many cancellations are currently being held back.
// It exists so a test harness can wait for a signal to have been deferred
// instead of sleeping a fixed duration and hoping — the same reason
// internal/cli's hook commands announce readiness rather than the test
// guessing when they are up.
func Pending() int {
	mu.Lock()
	defer mu.Unlock()
	return len(pending)
}

// Interrupt applies cancel now, or queues it if a critical section is
// running. It reports whether the cancellation was deferred, and writes
// DeferMessage to notify when it was (notify may be nil).
//
// It is deliberately the *caller's* cancel func rather than an exit: the
// first signal in atl means "unwind gracefully" (internal/cli.Execute
// turns that into exit 2), and the second signal — which never reaches
// this function, because the caller escalates before consulting us — is
// the immediate exit.
func Interrupt(cancel func(), notify io.Writer) bool {
	mu.Lock()
	if depth == 0 {
		mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return false
	}
	if cancel != nil {
		pending = append(pending, cancel)
	}
	mu.Unlock()
	if notify != nil {
		fmt.Fprintln(notify, DeferMessage)
	}
	return true
}
