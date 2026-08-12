package auth

import (
	"encoding/base64"
	"net/http"

	"github.com/visterion/atlassian-cli/internal/transport"
)

type apiToken struct{ email, cred string }

// NewAPIToken builds Basic auth from the Atlassian account email and an API
// token. Bitbucket uses the same form: the account email, not the Bitbucket
// username (spec §2.1).
//
// The exact blob that goes on the wire is registered for redaction here
// (spec §4.5, final review I-1). That was the encoding bug: Basic auth
// transmits base64(email + ":" + token), in which the token's own bytes
// need not appear at all — whether they do depends on whether len(email)+1
// is a multiple of three — so a server echoing the header back walked
// straight through Redact. This is the one place every Basic-auth
// credential is turned into its wire form, exec-sourced ones included
// (applyBasic), and the only place that can compute it.
//
// The bare token is deliberately *not* registered here: whichever source
// produced it does that (the store and ATL_TOKEN in internal/cmd's
// target.go, `atl login`'s own readToken, credential_exec's run), and
// registering it twice would make those registrations unfalsifiable —
// removing any one of them would change nothing observable, which is this
// codebase's defining defect.
func NewAPIToken(email, token string) Authenticator {
	cred := base64.StdEncoding.EncodeToString([]byte(email + ":" + token))
	transport.RegisterSecret(cred)
	return &apiToken{email: email, cred: cred}
}

func (a *apiToken) Kind() string { return KindAPIToken }

func (a *apiToken) Apply(r *http.Request) error {
	r.Header.Set("Authorization", "Basic "+a.cred)
	return nil
}
