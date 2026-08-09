package auth

import (
	"encoding/base64"
	"net/http"
)

type apiToken struct{ email, token string }

// NewAPIToken builds Basic auth from the Atlassian account email and an API
// token. Bitbucket uses the same form: the account email, not the Bitbucket
// username (spec §2.1).
func NewAPIToken(email, token string) Authenticator { return &apiToken{email, token} }

func (a *apiToken) Kind() string { return "api-token" }

func (a *apiToken) Apply(r *http.Request) error {
	cred := base64.StdEncoding.EncodeToString([]byte(a.email + ":" + a.token))
	r.Header.Set("Authorization", "Basic "+cred)
	return nil
}
