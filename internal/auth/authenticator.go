// Package auth turns a stored credential into an Authorization header.
// The interface is deliberately narrow so a future ssh-agent style broker
// becomes an additional implementation rather than a rewrite (spec §4.8).
package auth

import "net/http"

type Authenticator interface {
	Apply(*http.Request) error
	Kind() string
}

// The three values Authenticator.Kind returns, which are also the three
// values products.*.credential_kind takes in the config file (spec §4.2,
// §4.3). They are declared here, in the package that *implements* the
// kinds, and referenced from internal/cmd rather than spelled twice.
//
// They were four raw literals across three files plus a separate constant
// block in internal/cmd (final review X-6). One comparison in particular
// made that dangerous rather than merely untidy: Probe tested
// `a.Kind() != "api-token"` -- a raw literal against another raw literal
// -- so changing either spelling would have silently stopped the probe
// running for API tokens with nothing failing to compile, and the only
// visible symptom would have been requests sent to a base the credential
// does not authenticate against.
const (
	KindAPIToken       = "api-token"
	KindAtlassianOAuth = "atlassian-oauth"
	KindBitbucketOAuth = "bitbucket-oauth"
)
