package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// tokenEndpointCredentialErrors are the RFC 6749 "error" values that mean
// the credentials themselves are the problem, as opposed to a transient or
// scope-related failure. This set is the single source of truth for that
// judgement: internal/api's response normaliser reads it through
// IsTokenEndpointCredentialError so the CLI cannot end up with two
// disagreeing opinions about what "invalid_grant" means.
//
// The field, never the status, is what identifies these: Atlassian's token
// endpoint answers 400 *or* 403 and Bitbucket's answers 400 (spec §2.4
// form 8, §6 rule 2), so a status-based rule would classify the same
// failure differently depending on which endpoint produced it.
var tokenEndpointCredentialErrors = map[string]bool{
	"invalid_grant":       true,
	"unauthorized_client": true,
	"invalid_client":      true,
}

// IsTokenEndpointCredentialError reports whether an RFC 6749 "error" value
// means the stored credential is dead and a re-login is the only way out
// (exit 4), rather than a failure worth retrying (exit 1).
func IsTokenEndpointCredentialError(code string) bool {
	return tokenEndpointCredentialErrors[code]
}

// checkTokenEndpointHost refuses to post credentials to a host that is not
// on the allowlist.
func checkTokenEndpointHost(tokenURL string, allow transport.HostChecker) error {
	u, err := url.Parse(tokenURL)
	if err != nil {
		return exitcode.NewError(fmt.Errorf("token endpoint %q is not a URL: %w", tokenURL, err))
	}
	if u.Scheme != "https" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" {
		return exitcode.NewError(fmt.Errorf("refusing to send credentials to %q over %s", tokenURL, u.Scheme))
	}
	if !allow.Allows(u.Hostname()) {
		return exitcode.NewError(fmt.Errorf("refusing to send the client secret to %q: host is not on the allowlist", u.Hostname()))
	}
	return nil
}

// TokenResponse is the token endpoint's success shape. Atlassian returns a
// new refresh_token on every refresh_token grant — the rotation this whole
// package exists to survive (spec §2.1).
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	TokenType    string `json:"token_type"`
}

// exchange posts a grant to an OAuth token endpoint and returns the parsed
// response. The request body is JSON because that is the form Atlassian
// documents for auth.atlassian.com/oauth/token.
//
// Nothing from the response body is ever echoed raw: the endpoint's error
// descriptions are attacker-influenced at worst and secret-adjacent at
// best, so they go through transport.Redact like every other message
// (spec §4.5).
func exchange(ctx context.Context, c *http.Client, tokenURL string, allow transport.HostChecker, params map[string]string) (*TokenResponse, error) {
	// The host is checked here rather than left to the transport: the
	// transport only inspects requests carrying an Authorization header,
	// and this one carries the client secret and the refresh token in its
	// body instead — the single most credential-bearing request atl makes
	// (§4.5). Checked before anything is marshalled, so a rejected host
	// never sees a byte.
	if allow == nil {
		allow = transport.Allowlist{}
	}
	if err := checkTokenEndpointHost(tokenURL, allow); err != nil {
		return nil, err
	}
	body, err := json.Marshal(params)
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(body))
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.Do(req)
	if err != nil {
		// No HTTP response at all: connectivity, not authentication. Exit
		// 4 is reserved exclusively for authentication (spec §3.4), and a
		// script branching on it would start a browser flow because a
		// proxy hiccupped.
		return nil, exitcode.NewError(fmt.Errorf("reaching the token endpoint %s: %w", tokenURL, err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, exitcode.NewError(fmt.Errorf("reading the token endpoint response: %w", err))
	}
	// atlassianReloginHint (not Bitbucket's) because exchange is the
	// Atlassian 3LO request-builder exclusively — oauth_bitbucket.go's
	// bitbucketExchange is the Bitbucket one, and passes its own hint (fix
	// round 3, NEW-3: this used to be hard-coded inside
	// parseTokenExchangeResponse itself, so a Bitbucket credential
	// rejection advised `atl login --oauth`, which routes straight to
	// Atlassian 3LO and can never re-authorise a Bitbucket consumer).
	return parseTokenExchangeResponse(tokenURL, resp.StatusCode, raw, atlassianReloginHint)
}

// atlassianReloginHint is the command exchange's own credential-rejection
// message points at (spec §2.1: this is the Atlassian 3LO exchange). It
// carries no --context because exchange runs on both the login path
// (ExchangeAuthorizationCode, where the user is at the command line and
// there is no resolved context yet) and the refresh path; every message
// that *does* know a context name spells it, through the two helpers
// below.
const atlassianReloginHint = "atl login --oauth"

// atlassianOAuthLogin and bitbucketOAuthLogin spell the login that
// re-authorises one grant, naming the context and the product it is about
// (final review X-9). A hint that names the context in prose and then
// prints a bare `atl login --oauth` sends the user at whichever context
// happens to be current -- and on a machine with more than one, that is a
// browser flow authorising the wrong tenant.
//
// clientID is included only when the context has none recorded: with one,
// `atl login --oauth` reuses it (internal/cmd's existingClientID), and
// asking for a value the user would have to look up when atl already has
// it is how advice stops being followed.
func atlassianOAuthLogin(ctxName, prod string, haveClientID bool) string {
	cmd := fmt.Sprintf("atl login --oauth --context %s --product %s", ctxName, prod)
	if !haveClientID {
		cmd += " --client-id <id> --client-secret-stdin"
	}
	return cmd
}

func bitbucketOAuthLogin(ctxName string, haveClientID bool) string {
	cmd := fmt.Sprintf("atl login --oauth --context %s --product bitbucket", ctxName)
	if !haveClientID {
		cmd += " --client-id <id> --client-secret-stdin"
	}
	return cmd
}

// parseTokenExchangeResponse turns a token endpoint's raw HTTP response into
// a TokenResponse or a classified error. It is shared by every provider's
// exchange function — Atlassian 3LO posts a JSON body, Bitbucket OAuth posts
// an application/x-www-form-urlencoded body authenticated with HTTP Basic
// auth (oauth_bitbucket.go) — because the parsing and the exit-code
// classification do not depend on how the request was authenticated: the
// "error" field, never the status, is what decides (spec §6 rule 2:
// Atlassian answers 400 or 403 here, Bitbucket answers 400).
//
// reloginHint is the command the credential-rejection message names, and it
// has to come from the caller: the two OAuth systems atl speaks have
// different login commands (`atl login --oauth` for Atlassian 3LO,
// `atl login --oauth --product bitbucket` for Bitbucket), and this function
// has no way to tell which token endpoint answered from the response body
// alone (fix round 3, NEW-3 — this was previously hard-coded to the
// Atlassian command, so a rejected Bitbucket credential told the user to
// run a command that reaches the wrong provider entirely).
func parseTokenExchangeResponse(tokenURL string, statusCode int, raw []byte, reloginHint string) (*TokenResponse, error) {
	// The error field decides first, whatever the status was.
	var fail struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if json.Valid(raw) {
		_ = json.Unmarshal(raw, &fail)
	}
	if fail.Error != "" {
		msg := fail.Error
		if fail.Description != "" {
			msg += ": " + fail.Description
		}
		msg = transport.Redact(msg)
		if IsTokenEndpointCredentialError(fail.Error) {
			return nil, exitcode.NewAuth(fmt.Errorf("the token endpoint rejected the stored credentials (%s); the OAuth grant is gone or was revoked: run `%s` to authorise atl again", msg, reloginHint))
		}
		return nil, exitcode.NewError(fmt.Errorf("the token endpoint refused the request (%s)", msg))
	}

	if statusCode < 200 || statusCode >= 300 {
		return nil, exitcode.NewError(fmt.Errorf("the token endpoint %s answered %d with no error field", tokenURL, statusCode))
	}

	var out TokenResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, exitcode.NewError(fmt.Errorf("parsing the token endpoint response: %w", err))
	}
	if out.AccessToken == "" {
		return nil, exitcode.NewError(fmt.Errorf("the token endpoint answered %d without an access token", statusCode))
	}
	// Every OAuth credential atl ever holds passes through here -- both
	// providers, both grant types -- so this is the one place that has to
	// register them for redaction (spec §4.5, final review I-1). Before
	// this, an access or refresh token echoed back in a later error
	// message was masked by nothing at all.
	transport.RegisterSecret(out.AccessToken)
	if out.RefreshToken != "" {
		transport.RegisterSecret(out.RefreshToken)
	}
	return &out, nil
}
