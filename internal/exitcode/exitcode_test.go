package exitcode

import (
	"errors"
	"fmt"
	"testing"
)

func TestFrom(t *testing.T) {
	if got := From(nil); got != OK {
		t.Errorf("nil -> %d, want %d", got, OK)
	}
	if got := From(errors.New("boom")); got != Error {
		t.Errorf("plain error -> %d, want %d", got, Error)
	}
	wrapped := fmt.Errorf("context: %w", &Err{Code: Auth, Err: errors.New("expired")})
	if got := From(wrapped); got != Auth {
		t.Errorf("wrapped auth error -> %d, want %d", got, Auth)
	}
}

// TestFromUnsetCodeIsNotSuccess guards C-2: OK is Code's zero value, so an
// *Err built without setting Code must not be read as a successful exit.
func TestFromUnsetCodeIsNotSuccess(t *testing.T) {
	got := From(&Err{Err: errors.New("boom")})
	if got == OK {
		t.Fatalf("an *Err with unset Code must never map to OK, got %d", got)
	}
	if got != Error {
		t.Errorf("unset Code -> %d, want %d", got, Error)
	}
}

func TestConstructorsSetExplicitCodes(t *testing.T) {
	if got := From(NewError(errors.New("x"))); got != Error {
		t.Errorf("NewError -> %d, want %d", got, Error)
	}
	if got := From(NewCancel(errors.New("x"))); got != Cancel {
		t.Errorf("NewCancel -> %d, want %d", got, Cancel)
	}
	if got := From(NewAuth(errors.New("x"))); got != Auth {
		t.Errorf("NewAuth -> %d, want %d", got, Auth)
	}
}

// TestErrErrorNilSafe guards M-4: &Err{Code: Auth} with no inner error must
// not panic when its Error() method is called, e.g. from main.go's error path.
func TestErrErrorNilSafe(t *testing.T) {
	e := &Err{Code: Auth}
	if e.Error() == "" {
		t.Fatal("Error() must return a non-empty string even with a nil Err field")
	}
}

// stubCoder is a minimal implementor of coder, used to exercise From's
// coder branch without depending on internal/api (which would create an
// import cycle from this internal test package — see apierror_test.go for
// the external-package test that does exercise the real *api.APIError).
type stubCoder struct {
	code Code
}

func (s *stubCoder) Error() string  { return "stub" }
func (s *stubCoder) ExitCode() Code { return s.code }

// TestFromNilCoderDoesNotPanic guards N-1: errors.As matches on type, not
// nil-ness, so a typed-nil *stubCoder stored in an error interface reaches
// From's coder branch as a non-nil interface value wrapping a nil pointer —
// the classic Go trap. Before the nil guard, calling ExitCode() on it would
// nil-deref inside the implementor (as *api.APIError's ExitCode does,
// dereferencing e.Status). From must return Error, never panic.
func TestFromNilCoderDoesNotPanic(t *testing.T) {
	var s *stubCoder // typed nil
	var err error = s
	got := From(err)
	if got != Error {
		t.Fatalf("typed-nil coder -> %d, want %d", got, Error)
	}
}

// TestFromCoderReturningOKIsNotSuccess guards N-2: mirrors
// TestFromUnsetCodeIsNotSuccess for the new coder branch. A coder
// implementor returning the zero value (OK) must not present as success —
// exactly the failure mode the *Err branch above exists to prevent (Task
// 1). *api.APIError never returns OK today, which is precisely why nobody
// would notice a missing guard until a later implementor does.
func TestFromCoderReturningOKIsNotSuccess(t *testing.T) {
	got := From(&stubCoder{code: OK})
	if got == OK {
		t.Fatalf("a coder returning OK must never map to OK, got %d", got)
	}
	if got != Error {
		t.Errorf("coder returning OK -> %d, want %d", got, Error)
	}
}
