package critical

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

// reset clears the package state between tests. The state is package-level
// because the signal handler that consults it is package-level too; tests
// therefore run sequentially and clean up after themselves.
func reset(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		mu.Lock()
		depth, pending = 0, nil
		mu.Unlock()
	})
}

func TestInterruptOutsideASectionCancelsImmediately(t *testing.T) {
	reset(t)
	cancelled := false
	var buf bytes.Buffer
	if deferred := Interrupt(func() { cancelled = true }, &buf); deferred {
		t.Fatal("no section is running, so nothing may be deferred")
	}
	if !cancelled {
		t.Fatal("cancel must run immediately outside a critical section")
	}
	if buf.Len() != 0 {
		t.Fatalf("nothing was deferred, so nothing may be announced; got %q", buf.String())
	}
}

func TestInterruptInsideASectionRunsOnlyAfterItEnds(t *testing.T) {
	reset(t)
	var order []string
	var buf bytes.Buffer

	err := Do(func() error {
		if deferred := Interrupt(func() { order = append(order, "cancel") }, &buf); !deferred {
			t.Error("a signal arriving inside the section must be deferred")
		}
		// The whole point: this line must still be reached and must run
		// before the cancellation takes effect.
		order = append(order, "persist")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "persist,cancel" {
		t.Fatalf("order was %v, want the persist to complete before the deferred cancel", order)
	}
	if !strings.Contains(buf.String(), "interrupt again") {
		t.Fatalf("the deferral must be announced and must name the escape hatch; got %q", buf.String())
	}
}

func TestNestedSectionsDoNotReleaseTheOuterOneEarly(t *testing.T) {
	reset(t)
	var mu sync.Mutex
	cancelled := false
	inner := false

	err := Do(func() error {
		Interrupt(func() {
			mu.Lock()
			cancelled = true
			mu.Unlock()
		}, nil)
		if err := Do(func() error { return nil }); err != nil {
			return err
		}
		mu.Lock()
		inner = cancelled
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if inner {
		t.Fatal("leaving a nested section must not apply the outer section's deferred cancel")
	}
	if !cancelled {
		t.Fatal("the deferred cancel must still run once the outermost section ends")
	}
}

func TestSecondInterruptIsAlsoQueuedNotDropped(t *testing.T) {
	reset(t)
	n := 0
	_ = Do(func() error {
		Interrupt(func() { n++ }, nil)
		Interrupt(func() { n++ }, nil)
		return nil
	})
	// The *user-visible* second-signal escalation lives in
	// internal/cli.escalateOnSignal, which exits the process before ever
	// reaching this package. What must not happen here is a queued
	// cancellation being silently dropped, which would leave a command
	// running after the user asked it to stop.
	if n != 2 {
		t.Fatalf("%d deferred cancels ran, want 2", n)
	}
}

func TestDoReturnsTheFunctionsErrorAndStillDrainsTheQueue(t *testing.T) {
	reset(t)
	cancelled := false
	want := errSentinel{}
	err := Do(func() error {
		Interrupt(func() { cancelled = true }, nil)
		return want
	})
	if err != want {
		t.Fatalf("Do must return fn's error unchanged, got %v", err)
	}
	if !cancelled {
		t.Fatal("a failing critical section must still release the deferred signal")
	}
}

type errSentinel struct{}

func (errSentinel) Error() string { return "sentinel" }
