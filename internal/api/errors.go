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

	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// APIError is the normalised representation of a failed API call. Raw is
// redacted at assignment time (see redactedRaw): it is an exported field on
// an error type, so the first caller that prints it for a debug flag must
// not be able to leak a token the server happened to echo back.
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

	// credentialRejected marks the one failure whose hint has to name a
	// login: an RFC 6749 credential error from a token endpoint. See
	// ApplyLoginHint.
	credentialRejected bool
}

// tokenEndpointHint is the hint NormalizeError can write on its own for a
// rejected credential. It names no login on purpose. An RFC 6749 credential
// error can only come from a token endpoint, i.e. only from an OAuth
// context, and this package knows neither which context nor which of the
// two unrelated OAuth providers (Atlassian 3LO, Bitbucket) that is — so any
// login it spelled would be a guess. The guess it used to make was
// `atl auth login`, with neither --oauth nor --context: on the very context
// that provokes this error that takes the API-token path, exits 0, and
// rewrites credential_kind to api-token, stranding the recorded
// oauth.client_id and making the stored refresh token unreachable (final
// review X-5, the eleventh instance of advice that cannot work).
//
// `atl auth status` is the one command that is always safe to name: it is
// read-only, needs no credential, and prints the context and provider the
// caller needs in order to pick the right login.
const tokenEndpointHint = "credentials were rejected by the token endpoint; run `atl auth status` to see which context and provider this credential belongs to"

// CredentialRejected reports whether this error is a token endpoint
// rejecting the credential itself (spec §6 rule 2), which is the failure
// whose hint has to point at a login.
func (e *APIError) CredentialRejected() bool {
	return e != nil && e.credentialRejected
}

// ApplyLoginHint replaces the provider-agnostic hint above with one naming
// the login that actually re-authenticates this credential. Only the caller
// knows that: it resolved the context and therefore knows which provider
// the credential came from and what has to be repeated to renew it
// (cmd.loginCommandFor). An empty command leaves the safe hint in place, so
// a caller that has nothing better to say cannot make the message worse.
func (e *APIError) ApplyLoginHint(loginCommand string) *APIError {
	if e == nil || !e.credentialRejected || loginCommand == "" {
		return e
	}
	e.Hint = fmt.Sprintf("credentials were rejected by the token endpoint; run `%s` to re-authenticate", loginCommand)
	return e
}

// Error implements the error interface. The rendered message is always
// passed through transport.Redact: even though the normaliser never copies
// raw response bodies into Messages/Hint for non-JSON shapes, a token could
// in principle appear in a JSON-shaped message (e.g. echoed back by the
// server), so every rendered message is redacted defensively.
func (e *APIError) Error() string {
	var b strings.Builder
	if e.Status == 0 {
		// No HTTP round trip happened at all (a network failure before any
		// response arrived). "HTTP 0" would read as a bug; say so plainly.
		fmt.Fprintf(&b, "%s: no HTTP response", e.Product)
	} else {
		fmt.Fprintf(&b, "%s: HTTP %d", e.Product, e.Status)
	}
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
// (spec §6 rule 2). Status 0 (no HTTP response at all, i.e. a network
// failure) is never Auth: exit 4 is reserved exclusively for
// authentication, and a connectivity failure is exit 1 (spec §3.4).
//
// Nil-safe on purpose: a typed-nil *APIError stored in an error interface
// is the classic Go trap, and exitcode.From reaches this method through
// exactly that path (errors.As matches on type, not nil-ness). Returning
// exitcode.Error here — mirrored by exitcode.From's own nil guard, so
// neither side alone has to be remembered — keeps that trap from becoming
// a panic at the process boundary.
func (e *APIError) ExitCode() exitcode.Code {
	if e == nil {
		return exitcode.Error
	}
	if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden {
		return exitcode.Auth
	}
	if e.isAuth {
		return exitcode.Auth
	}
	return exitcode.Error
}

// The RFC 6749 "error" values that signal the caller's credentials
// themselves are the problem live in internal/auth
// (auth.IsTokenEndpointCredentialError), which is also where the token
// exchange that provokes them happens. Keeping the list in one place means
// a value added there — a new Atlassian error code, say — cannot leave this
// normaliser classifying the same failure as exit 1 while the authenticator
// treats it as exit 4. Atlassian's token endpoint answers these with 400 or
// 403 and Bitbucket answers 400, so the field is the only reliable signal
// (spec §6 rule 2).

// jiraOldSearchPath is the removed Jira search endpoint. A 410 there needs a
// pointer at its replacement (spec §6, §2.3).
const jiraOldSearchPath = "/rest/api/3/search"

// jiraNewSearchPath is the replacement endpoint named in the hint.
const jiraNewSearchPath = "/rest/api/3/search/jql"

// gatewayHost is api.atlassian.com, the host in front of the gateway-shaped
// responses (spec §2.4 form 6). A 404 with a non-JSON body here is not "the
// site does not exist" — it is a different failure the gateway-shape branch
// further down already covers when the body parses as JSON.
const gatewayHost = "api.atlassian.com"

// bitbucketAPIHost is the fixed host Bitbucket answers on. Bitbucket has no
// per-tenant "site" the way Jira/Confluence do, so a 404 there must never
// be reported as "the site does not exist".
const bitbucketAPIHost = "api.bitbucket.org"

// NormalizeError builds an *APIError from a product's raw HTTP response.
// product identifies which of Jira/Confluence/Bitbucket issued the call;
// resp carries the status and (optionally) the originating request, used to
// recognise the Jira search path (rule 8) and the request host (site-vs-
// gateway distinction); body is the raw response body, which may be nil,
// empty, non-JSON, or one of the eight known JSON shapes.
func NormalizeError(product string, resp *http.Response, body []byte) *APIError {
	e := &APIError{
		Product: product,
		Fields:  map[string]string{},
	}
	if resp != nil {
		e.Status = resp.StatusCode
	}

	// Rule: 410 Gone on the removed Jira search path names its replacement.
	// Evaluated once, up front, independent of whether the body below turns
	// out to be empty, non-JSON, or Jira-shaped — the old endpoint can
	// answer 410 with any of those (spec §6, §2.3).
	if product == "jira" && e.Status == http.StatusGone && isJiraOldSearchPath(resp) {
		e.Hint = fmt.Sprintf("the old search endpoint was removed; use %s instead", jiraNewSearchPath)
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
		if err := json.Unmarshal(body, &tok); err == nil && auth.IsTokenEndpointCredentialError(tok.Error) {
			e.isAuth = true
			e.Messages = append(e.Messages, tok.Error)
			if tok.ErrorDescription != "" {
				e.Messages = append(e.Messages, tok.ErrorDescription)
			}
			e.credentialRejected = true
			e.Hint = tokenEndpointHint
			e.Raw = redactedRaw(body)
			return e
		}
	}

	// Rule 3: an empty or non-JSON body is a normal case with its own
	// branch, never an unmarshal error, and its content is never echoed
	// raw into the message. Non-JSON is decided on the Content-Type header
	// when present (spec §2.4 form 7 is identified by "Content-Type:
	// text/html", and a server can in principle return a validly-parseable
	// JSON body under a non-JSON content type); json.Valid is the fallback
	// when the header is absent or itself claims JSON. A 404 means the
	// site itself does not exist or is misspelled, but only when the
	// request actually went to a per-tenant site host — the gateway and
	// Bitbucket's fixed API host never get this message (distinguishable
	// from the 401 text/html case by status; spec §6).
	if isNonJSONBody(resp, body) {
		switch e.Status {
		case http.StatusNotFound:
			host := requestHost(resp)
			if isSiteHost(host) {
				e.Messages = []string{fmt.Sprintf("the configured host %q does not answer as an Atlassian site", host)}
				e.Hint = "the site may not exist or be misspelled; check it with `atl context show`"
			} else {
				e.Messages = []string{"request failed with no readable error body"}
			}
		case http.StatusUnauthorized, http.StatusForbidden:
			e.Messages = []string{"authentication failed"}
		default:
			e.Messages = []string{"request failed with no readable error body"}
		}
		return e
	}

	e.Raw = redactedRaw(body)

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
	// is the useful part. (The rule-8 410/search-path hint was already
	// applied above, independent of this branch.)
	var jira struct {
		ErrorMessages []string          `json:"errorMessages"`
		Errors        map[string]string `json:"errors"`
	}
	if err := json.Unmarshal(body, &jira); err == nil && (len(jira.ErrorMessages) > 0 || len(jira.Errors) > 0) {
		e.Messages = append(e.Messages, jira.ErrorMessages...)
		for k, v := range jira.Errors {
			e.Fields[k] = v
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

// redactedRaw stores body through transport.Redact before it is ever
// assigned to APIError.Raw, so a caller that prints Raw for a debug flag
// cannot leak a token the server happened to echo back.
func redactedRaw(body []byte) json.RawMessage {
	return json.RawMessage(transport.Redact(string(body)))
}

// isNonJSONBody reports whether body should be treated as the "empty or
// non-JSON" case (rule 3) rather than parsed as one of the JSON shapes. An
// empty body always qualifies. When the response carries a Content-Type
// that does not mention JSON, that header wins outright — spec §2.4 form 7
// is identified by "Content-Type: text/html", and a server can in
// principle serve a validly-parseable JSON body under a non-JSON content
// type, which json.Valid alone would miss. Otherwise json.Valid decides.
func isNonJSONBody(resp *http.Response, body []byte) bool {
	if len(body) == 0 {
		return true
	}
	if resp != nil {
		if ct := resp.Header.Get("Content-Type"); ct != "" && !strings.Contains(strings.ToLower(ct), "json") {
			return true
		}
	}
	return !json.Valid(body)
}

// requestHost returns the host resp's originating request was sent to, or
// "" if that information is unavailable.
func requestHost(resp *http.Response) string {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return ""
	}
	return resp.Request.URL.Host
}

// isSiteHost reports whether host is a per-tenant Atlassian site host, as
// opposed to the fixed api.atlassian.com gateway or api.bitbucket.org
// hosts. Only a site host can be "the site does not exist" (spec §6).
func isSiteHost(host string) bool {
	return host != "" && host != gatewayHost && host != bitbucketAPIHost
}

// isJiraOldSearchPath reports whether resp's originating request targeted
// the removed /rest/api/3/search endpoint, as opposed to its replacement or
// an unrelated path. It matches the path as a segment anywhere in the URL
// (not just as a prefix) because the gateway prepends /ex/jira/{cloudId}
// ahead of the product path (spec §2.2) — a prefix-only check would never
// fire for OAuth or scoped-token callers, who are routed through the
// gateway and are, per spec §3.5, the preferred interactive path. The
// match is anchored to a path segment boundary so
// "/rest/api/3/searchfoo" is correctly rejected.
func isJiraOldSearchPath(resp *http.Response) bool {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return false
	}
	path := resp.Request.URL.Path
	idx := strings.Index(path, jiraOldSearchPath)
	if idx == -1 {
		return false
	}
	rest := path[idx+len(jiraOldSearchPath):]
	if rest != "" && rest[0] != '/' {
		// A false-positive prefix match, e.g. ".../search-suggestions".
		return false
	}
	if strings.HasPrefix(rest, jiraNewSearchPath[len(jiraOldSearchPath):]) {
		// This is the replacement endpoint itself ("/search/jql"), not the
		// removed one.
		return false
	}
	return true
}
