// Package exitcode maps errors to the process exit codes atl promises.
// The set mirrors gh so scripts and agents trained on gh behave correctly:
// 2 means the user cancelled, not a usage error (spec §3.4).
package exitcode

import "errors"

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
	return Error
}
