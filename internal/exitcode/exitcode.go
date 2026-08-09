// Package exitcode maps errors to the process exit codes atl promises.
// The set mirrors gh so scripts and agents trained on gh behave correctly:
// 2 means the user cancelled, not a usage error (spec §3.4).
package exitcode

import (
	"errors"
	"reflect"
)

type Code int

const (
	OK     Code = 0
	Error  Code = 1 // general failure, including usage errors
	Cancel Code = 2 // user aborted: Ctrl-C, cancelled browser flow, declined prompt
	Auth   Code = 4 // credential missing, invalid or expired
)

type Err struct {
	Code Code
	Err  error
}

func (e *Err) Error() string {
	if e.Err == nil {
		return "unknown error"
	}
	return e.Err.Error()
}
func (e *Err) Unwrap() error { return e.Err }

// NewError, NewCancel and NewAuth construct an *Err with an explicit,
// non-zero code. Prefer these over building &Err{} literals: Code's zero
// value is OK, so a literal that forgets to set Code silently becomes a
// success exit, and callers across the codebase would inherit that mistake
// one at a time. Auth is reserved exclusively for authentication failures.
func NewError(err error) *Err  { return &Err{Code: Error, Err: err} }
func NewCancel(err error) *Err { return &Err{Code: Cancel, Err: err} }
func NewAuth(err error) *Err   { return &Err{Code: Auth, Err: err} }

// coder is implemented by any error type that knows its own exit code
// without wrapping an *Err — e.g. api.APIError, whose code depends on
// HTTP status or a parsed token-endpoint error field rather than on a
// value this package constructs. Keeping the coupling one-directional
// (exitcode defines the interface, other packages merely satisfy it)
// avoids exitcode depending on api.
type coder interface {
	ExitCode() Code
}

func From(err error) Code {
	if err == nil {
		return OK
	}
	var e *Err
	if errors.As(err, &e) {
		if e.Code == OK {
			// A caller built an *Err without setting Code. OK must never be
			// reachable except via a nil error: this is a bug in the caller,
			// but it must not present as success (spec §3.4).
			return Error
		}
		return e.Code
	}
	var c coder
	if errors.As(err, &c) {
		// Mirror the *Err guard above: a coder implementation that returns
		// the zero value (OK) must not present as success — same failure
		// mode the *Err branch exists to prevent (Task 1). isNilCoder
		// guards the other classic trap: errors.As can match a typed-nil
		// pointer stored in the error interface (the interface value
		// itself is then non-nil), and calling a method on it would
		// nil-deref inside the implementor unless it defends itself;
		// checking here means callers don't have to remember to make
		// every future implementation nil-safe on its own.
		if isNilCoder(c) {
			return Error
		}
		if code := c.ExitCode(); code != OK {
			return code
		}
		return Error
	}
	return Error
}

// isNilCoder reports whether c, a non-nil interface value, wraps a nil
// concrete value (a typed nil, e.g. a nil *api.APIError). Only kinds that
// can be nil are checked; reflect.Value.IsNil panics on other kinds, so a
// coder implemented by a non-pointer type is deliberately never treated as
// nil here.
func isNilCoder(c coder) bool {
	if c == nil {
		return true
	}
	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface:
		return v.IsNil()
	default:
		return false
	}
}
