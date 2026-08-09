package config

import (
	"regexp"
	"time"
)

// SchemaVersion is the highest version this build understands.
const SchemaVersion = 1

type File struct {
	Version        int                 `yaml:"version"`
	CurrentContext string              `yaml:"current-context,omitempty"`
	Contexts       map[string]*Context `yaml:"contexts"`

	// unknown holds keys written by a newer atl. They are carried through on
	// save so an older binary cannot silently drop a newer one's fields.
	unknown map[string]any `yaml:"-"`
}

type Context struct {
	Site               string `yaml:"site,omitempty"`
	CloudID            string `yaml:"cloud_id,omitempty"`
	BitbucketWorkspace string `yaml:"bitbucket_workspace,omitempty"`
	Email              string `yaml:"email,omitempty"`
	// Store records which credential store this context's secrets live in:
	// "keyring" (or empty, the default), "file" or "insecure". It is not a
	// secret and not a duplicate of anything — without it, every command
	// after `atl login --store file` would need ATL_STORE=file set forever,
	// and forgetting it looks exactly like being logged out.
	Store          string              `yaml:"store,omitempty"`
	Products       map[string]*Product `yaml:"products,omitempty"`
	CredentialExec *ExecSpec           `yaml:"credential_exec,omitempty"`
}

type Product struct {
	// CredentialKind names the authentication *mechanism*: api-token,
	// atlassian-oauth or bitbucket-oauth. "exec" is deliberately not a
	// fourth value here — it is a credential *source*, layered on top of
	// one of the three kinds via CredentialExec below, not a kind of its
	// own (spec §4.3; see also internal/cmd/target.go's authenticatorFor).
	// It deliberately says nothing
	// about which host the credential is valid against — that is TokenBase's
	// job. Folding both into one value is what made a scoped API token
	// resolve to the site URL (Task 7 review, N-1).
	CredentialKind string `yaml:"credential_kind,omitempty"`
	// TokenBase records which base an api-token authenticates against:
	// "site" (https://{site}) or "gateway"
	// (https://api.atlassian.com/ex/{product}/{cloudId}). A bare API token
	// looks identical either way, so this is the probe's answer written down
	// (§4.3); when it is missing the probe runs again rather than the base
	// being guessed from whether a site happens to be configured.
	TokenBase string `yaml:"token_base,omitempty"`

	OAuth                *OAuthSpec `yaml:"oauth,omitempty"`
	AccessTokenExpiresAt *time.Time `yaml:"access_token_expires_at,omitempty"`
	TokenExpiresAt       *time.Time `yaml:"token_expires_at,omitempty"`
	LastRotationAt       *time.Time `yaml:"last_rotation_at,omitempty"`
}

type OAuthSpec struct {
	ClientID string   `yaml:"client_id"`
	Scopes   []string `yaml:"scopes,omitempty"`
}

type ExecSpec struct {
	Command string            `yaml:"command"`
	Args    []string          `yaml:"args,omitempty"`
	Env     map[string]string `yaml:"env,omitempty"`
	// Timeout is a plain time.Duration, not a custom wrapper type. N-5
	// assumed this round-trips as raw nanoseconds and can't parse the
	// documented "10s"-style format; verified against the actual dependency
	// (gopkg.in/yaml.v3 v3.0.1) that this is not the case — see
	// TestExecSpecTimeoutRoundTripsAsDurationString and its comment.
	Timeout time.Duration `yaml:"timeout,omitempty"`
}

var contextNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ValidContextName constrains names because they form part of the keyring key
// (spec §4.4); a ':' in a name would make the key ambiguous.
func ValidContextName(s string) bool { return contextNameRe.MatchString(s) }
