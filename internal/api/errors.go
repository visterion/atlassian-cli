// Package api normalises the eight structurally different error shapes
// returned by Jira, Confluence, Bitbucket and the api.atlassian.com gateway
// into one APIError (spec §2.4, §6):
//
//  1. Jira: {"errorMessages":[...],"errors":{...}}.
//  2. Confluence v2: {"errors":[{"status","code","title","detail"}]}.
//  3. Bitbucket with a body: {"type":"error","error":{...}} plus a
//     top-level "data" object.
//  4. Bitbucket 401 with Basic auth: an empty body.
//  5. Bitbucket 401 with a Bearer token: {"type":"error","error":{"message"}}.
//  6. The api.atlassian.com gateway: {"timestamp","status","error","message","path"}.
//  7. The site URL unauthenticated: plain text or HTML.
//  8. The OAuth token endpoints: RFC 6749 {"error","error_description"},
//     and {"code":401,"message":"Unauthorized"} from accessible-resources.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/transport"
)

// APIError is the normalised representation of a failed API call.
type APIError struct {
	Status   int
	Product  string
	Messages []string
	Fields   map[string]string
	Hint     string
	Raw      json.RawMessage

	// isAuth is set when the failure is an authentication failure that the
	// status code alone would not reveal (the OAuth token-endpoint shapes,
	// spec §6 rule 2). Status 401/403 is handled separately in ExitCode.
	isAuth bool
}

// Error implements the error interface. The rendered message is always
// passed through transport.Redact: even though the normaliser never copies
// raw response bodies into Messages/Hint for non-JSON shapes, a token could
// in principle appear in a JSON-shaped message (e.g. echoed back by the
// server), so every rendered message is redacted defensively.
func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: HTTP %d", e.Product, e.Status)
	if len(e.Messages) > 0 {
		fmt.Fprintf(&b, ": %s", strings.Join(e.Messages, "; "))
	}
	if e.Hint != "" {
		fmt.Fprintf(&b, " (%s)", e.Hint)
	}
	return transport.Redact(b.String())
}

// ExitCode maps the normalised error onto the process exit codes atl
// promises. The status code decides first (spec §6 rule 1): 401 and 403
// always map to exitcode.Auth, regardless of whether a body exists or
// parses. isAuth covers the token-endpoint shapes, which signal an
// authentication failure through the "error" field rather than the status
// (spec §6 rule 2).
func (e *APIError) ExitCode() exitcode.Code {
	if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden {
		return exitcode.Auth
	}
	if e.isAuth {
		return exitcode.Auth
	}
	return exitcode.Error
}

// tokenEndpointErrors are the RFC 6749 "error" values that signal the
// caller's credentials themselves are the problem, as opposed to a
// transient or scope-related failure. Atlassian's token endpoint answers
// these with 400 or 403 and Bitbucket answers 400, so the field is the only
// reliable signal (spec §6 rule 2).
var tokenEndpointErrors = map[string]bool{
	"invalid_grant":       true,
	"unauthorized_client": true,
	"invalid_client":      true,
}

// jiraOldSearchPath is the removed Jira search endpoint. A 410 there needs a
// pointer at its replacement (spec §6 rule 8).
const jiraOldSearchPath = "/rest/api/3/search"

// jiraNewSearchPath is the replacement endpoint named in the hint.
const jiraNewSearchPath = "/rest/api/3/search/jql"

// NormalizeError builds an *APIError from a product's raw HTTP response.
// product identifies which of Jira/Confluence/Bitbucket issued the call;
// resp carries the status and (optionally) the originating request, used to
// recognise the Jira search path for rule 8; body is the raw response body,
// which may be nil, empty, non-JSON, or one of the eight known JSON shapes.
func NormalizeError(product string, resp *http.Response, body []byte) *APIError {
	e := &APIError{
		Product: product,
		Fields:  map[string]string{},
	}
	if resp != nil {
		e.Status = resp.StatusCode
	}

	// Rule 2: token-endpoint shape, recognised by the "error" field, never
	// by status. Checked before the JSON-validity branch below because it
	// must win even on a status this normaliser would otherwise treat as
	// a generic failure (e.g. Bitbucket's 400).
	if json.Valid(body) {
		var tok struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		if err := json.Unmarshal(body, &tok); err == nil && tokenEndpointErrors[tok.Error] {
			e.isAuth = true
			e.Messages = append(e.Messages, tok.Error)
			if tok.ErrorDescription != "" {
				e.Messages = append(e.Messages, tok.ErrorDescription)
			}
			e.Hint = "credentials were rejected by the token endpoint; run `atl auth login` to re-authenticate"
			e.Raw = json.RawMessage(body)
			return e
		}
	}

	// Rule 3: an empty or non-JSON body is a normal case with its own
	// branch, never an unmarshal error, and its content is never echoed
	// raw into the message. A 404 here means the site itself does not
	// exist or is misspelled (distinguishable from the 401 text/html case
	// by status).
	if len(body) == 0 || !json.Valid(body) {
		switch e.Status {
		case http.StatusNotFound:
			e.Messages = []string{"site not found"}
			e.Hint = fmt.Sprintf("the %s site could not be reached; check the configured URL", product)
		case http.StatusUnauthorized, http.StatusForbidden:
			e.Messages = []string{"authentication failed"}
		default:
			e.Messages = []string{"request failed with no readable error body"}
		}
		return e
	}

	e.Raw = json.RawMessage(body)

	// Rule 4: the api.atlassian.com gateway shape, returned before the
	// request reaches the product. A 404 here hints that the cached cloud
	// id may be stale.
	var gw struct {
		Timestamp string `json:"timestamp"`
		Path      string `json:"path"`
		Message   string `json:"message"`
	}
	if err := json.Unmarshal(body, &gw); err == nil && gw.Timestamp != "" && gw.Path != "" {
		if gw.Message != "" {
			e.Messages = append(e.Messages, gw.Message)
		}
		if e.Status == http.StatusNotFound {
			e.Hint = "the cached cloud id may be stale; run `atl context refresh-cloudid`"
		}
		return e
	}

	// Rule 5: Confluence v2 shape. Confluence answers unauthorised requests
	// with 404 rather than 401, so a 404 here is a permission or scope
	// problem, not a stale cloud id.
	var conf struct {
		Errors []struct {
			Status int    `json:"status"`
			Code   string `json:"code"`
			Title  string `json:"title"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &conf); err == nil && len(conf.Errors) > 0 && conf.Errors[0].Code != "" {
		for _, ce := range conf.Errors {
			msg := ce.Title
			if ce.Detail != "" {
				msg = ce.Detail
			}
			if msg != "" {
				e.Messages = append(e.Messages, msg)
			}
		}
		if e.Status == http.StatusNotFound {
			e.Hint = "likely a missing scope or permission, not a stale cloud id"
		}
		return e
	}

	// Rule 6: Jira shape. errorMessages become Messages, errors becomes
	// Fields — for a rejected issue create, that field-to-message mapping
	// is the useful part. Rule 8: a 410 on the removed search path hints
	// at its replacement.
	var jira struct {
		ErrorMessages []string          `json:"errorMessages"`
		Errors        map[string]string `json:"errors"`
	}
	if err := json.Unmarshal(body, &jira); err == nil && (len(jira.ErrorMessages) > 0 || len(jira.Errors) > 0) {
		e.Messages = append(e.Messages, jira.ErrorMessages...)
		for k, v := range jira.Errors {
			e.Fields[k] = v
		}
		if e.Status == http.StatusGone && isJiraOldSearchPath(resp) {
			e.Hint = fmt.Sprintf("the old search endpoint was removed; use %s instead", jiraNewSearchPath)
		}
		return e
	}

	// Rule 7: Bitbucket shape. error.message and error.detail plus the
	// top-level data.announcement_url, which on a 410 is the genuinely
	// useful part.
	var bb struct {
		Type  string `json:"type"`
		Error struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		} `json:"error"`
		Data struct {
			AnnouncementURL string `json:"announcement_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &bb); err == nil && bb.Type == "error" {
		if bb.Error.Message != "" {
			e.Messages = append(e.Messages, bb.Error.Message)
		}
		if bb.Error.Detail != "" {
			e.Messages = append(e.Messages, bb.Error.Detail)
		}
		if bb.Data.AnnouncementURL != "" {
			e.Messages = append(e.Messages, bb.Data.AnnouncementURL)
		}
		return e
	}

	// Form 8b: accessible-resources answers with {"code":401,"message":"Unauthorized"}.
	var acc struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &acc); err == nil && acc.Code != 0 && acc.Message != "" {
		e.Messages = append(e.Messages, acc.Message)
		return e
	}

	// Fallback: a JSON body of a shape none of the above rules recognise.
	e.Messages = []string{"unrecognized error response"}
	return e
}

// isJiraOldSearchPath reports whether resp's originating request targeted
// the removed /rest/api/3/search endpoint, as opposed to its replacement or
// an unrelated path.
func isJiraOldSearchPath(resp *http.Response) bool {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return false
	}
	path := resp.Request.URL.Path
	return strings.HasPrefix(path, jiraOldSearchPath) && !strings.HasPrefix(path, jiraNewSearchPath)
}
