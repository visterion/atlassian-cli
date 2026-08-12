package exitcode_test

// External test package (not `exitcode`) so this can import api, which
// itself imports exitcode, without creating an import cycle.

import (
	"net/http"
	"testing"

	"github.com/visterion/atlassian-cli/internal/api"
	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// TestFromRecognizesAPIError guards C-2: exitcode.From must reach exit 4 for
// an *api.APIError produced by a 401, even though APIError never wraps an
// *exitcode.Err. Before this fix, From only recognised *exitcode.Err via
// errors.As, so an *api.APIError returned up the call stack fell through to
// the generic Error branch and became exit 1 for every status, including
// 401 — rule 1's whole guarantee ("401/403 decide first") was inert outside
// api's own unit tests, because ExitCode() was called by nothing but them.
func TestFromRecognizesAPIError(t *testing.T) {
	unauthorized := api.NormalizeError("jira", &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}}, nil)
	if got := exitcode.From(unauthorized); got != exitcode.Auth {
		t.Fatalf("From(401 APIError) = %d, want %d", got, exitcode.Auth)
	}

	h := http.Header{}
	h.Set("Content-Type", "application/json")
	serverError := api.NormalizeError("jira", &http.Response{StatusCode: http.StatusInternalServerError, Header: h}, []byte(`{"errorMessages":["boom"],"errors":{}}`))
	if got := exitcode.From(serverError); got != exitcode.Error {
		t.Fatalf("From(500 APIError) = %d, want %d", got, exitcode.Error)
	}
}
