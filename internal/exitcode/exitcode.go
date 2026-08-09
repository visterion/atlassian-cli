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

func (e *Err) Error() string { return e.Err.Error() }
func (e *Err) Unwrap() error { return e.Err }

func From(err error) Code {
	if err == nil {
		return OK
	}
	var e *Err
	if errors.As(err, &e) {
		return e.Code
	}
	return Error
}
