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
