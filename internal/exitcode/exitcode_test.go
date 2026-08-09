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
