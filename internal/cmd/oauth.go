package cmd

import (
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/ufelmann/atlassian-cli/internal/auth"
	"github.com/ufelmann/atlassian-cli/internal/auth/store"
	"github.com/ufelmann/atlassian-cli/internal/config"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/product"
	"github.com/ufelmann/atlassian-cli/internal/transport"
)

// rotationLockTimeout is how long a process waits for another one's
// rotation before giving up. It is generous on purpose: the thing being
// waited for is a single token exchange, and giving up early is what
// produces the double redemption that revokes the grant. A timeout here is
// exit 1 (spec §3.4, §4.6).
const rotationLockTimeout = 30 * time.Second

// oauthTokenURL and oauthAuthorizeURL are the 3LO endpoints, indirected so
// a test can point them at an httptest server. They are variables for that
// reason alone; nothing in the shipped CLI changes them, and there is
// deliberately no flag or environment variable that does — a redirectable
// token endpoint is a credential-exfiltration switch.
var (
	oauthTokenURL     = auth.AtlassianTokenURL
	oauthAuthorizeURL = auth.AtlassianAuthorizeURL
	// oauthTokenHosts gates which host may receive the client secret and
	// the refresh token, which travel in the exchange's *body* and are
	// therefore invisible to the transport's own header-based check
	// (§4.5). nil means the fixed allowlist — auth.atlassian.com — which
	// is what ships; a test replaces it only together with oauthTokenURL.
	oauthTokenHosts transport.HostChecker
)

// configOAuthState stores the two pieces of OAuth bookkeeping that are not
// secrets — the cached access token's expiry and the moment the refresh
// token was last rotated — in the config file, because the keyring holds
// bare tokens only (spec §2.5, §4.4).
//
// Neither method takes the §4.6 lock. That is not an oversight: the
// authenticator calls Record with the lock already held, and flock on the
// same file from the same process blocks against itself, so locking here
// would deadlock every rotation against its own writer.
type configOAuthState struct {
	path    string
	context string
	product string
}

func (s configOAuthState) AccessExpiry() (time.Time, error) {
	cfg, err := config.Load(s.path)
	if err != nil {
		return time.Time{}, err
	}
	cc := cfg.Contexts[s.context]
	if cc == nil {
		return time.Time{}, nil
	}
	pc := cc.Products[s.product]
	if pc == nil || pc.AccessTokenExpiresAt == nil {
		return time.Time{}, nil
	}
	return *pc.AccessTokenExpiresAt, nil
}

func (s configOAuthState) Record(accessExpiresAt, rotatedAt time.Time) error {
	cfg, err := config.Load(s.path)
	if err != nil {
		return err
	}
	cc := cfg.Contexts[s.context]
	if cc == nil {
		return fmt.Errorf("context %q disappeared from %s while its token was being refreshed", s.context, s.path)
	}
	if cc.Products == nil {
		cc.Products = map[string]*config.Product{}
	}
	pc := cc.Products[s.product]
	if pc == nil {
		pc = &config.Product{}
		cc.Products[s.product] = pc
	}
	if accessExpiresAt.IsZero() {
		// No usable cached access token — the V-1 fallback. Recording an
		// expiry anyway would make the next process trust a cache that is
		// not there and then fail to find the token.
		pc.AccessTokenExpiresAt = nil
	} else {
		e := accessExpiresAt.UTC()
		pc.AccessTokenExpiresAt = &e
	}
	r := rotatedAt.UTC()
	pc.LastRotationAt = &r
	return saveConfigFile(cfg, s.path)
}

// credentialKeyFor names the store entry holding kind for product p of
// context name. There are two shapes and the credential kind decides
// which: an API token is product-scoped, while a 3LO grant is scoped to
// the app and shared by every product it covers (store.OAuthKey). Every
// command that reaches into the store for a product — status, logout,
// refresh — has to ask this rather than assume, or it reports and deletes
// keys nothing ever wrote.
func credentialKeyFor(name string, cc *config.Context, p product.Product, kind store.Kind) string {
	pc := productConfig(cc, p)
	if pc.CredentialKind == kindAtlassianOAuth && pc.OAuth != nil && pc.OAuth.ClientID != "" {
		return store.OAuthKey(name, store.Fingerprint(pc.OAuth.ClientID), kind)
	}
	return store.Key(name, string(p), kind)
}

// newAtlassianOAuth builds the 3LO authenticator for one product of one
// context out of the config, the credential store and the cross-process
// lock.
func newAtlassianOAuth(cmd *cobra.Command, name string, cc *config.Context, p product.Product) (auth.Authenticator, error) {
	if p == product.Bitbucket {
		// Not a limitation of this build: a 3LO bearer token does not
		// authenticate against api.bitbucket.org at all. Bitbucket OAuth
		// is a separate system with its own consumers, registered in the
		// workspace settings rather than the Developer Console (spec
		// §2.1).
		return nil, exitcode.NewError(fmt.Errorf("context %q uses Atlassian 3LO for bitbucket, which Bitbucket does not accept: use a scoped API token, or a Bitbucket OAuth consumer from the workspace settings", name))
	}
	pc := productConfig(cc, p)
	if pc.OAuth == nil || pc.OAuth.ClientID == "" {
		return nil, exitcode.NewAuth(fmt.Errorf("context %q has no OAuth client id recorded for %s: run `atl login --oauth`", name, p))
	}
	st, err := openStoreFor(cmd, cc)
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	path, err := config.Path()
	if err != nil {
		return nil, exitcode.NewError(fmt.Errorf("locating the config file: %w", err))
	}
	dir := filepath.Dir(path)

	return auth.NewAtlassianOAuth(auth.AtlassianOAuthOptions{
		Context:  name,
		Product:  string(p),
		ClientID: pc.OAuth.ClientID,
		Store:    st,
		State:    configOAuthState{path: path, context: name, product: string(p)},
		Lock: func() (func(), error) {
			return config.LockTimeout(dir, rotationLockTimeout)
		},
		TokenURL:  oauthTokenURL,
		Allowlist: oauthTokenHosts,
		Client:    transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: cc.Site}}),
		Stderr:    errStream(cmd),
	})
}

// warnGrantAge is the day-60 hint from spec §3.5. It is deliberately not
// an expiry warning, because a reliable one is structurally impossible:
// the 90-day window only runs while atl is *not* used, and any invocation
// able to warn has already reset it. Someone who acts on day 76 did not
// need the warning; someone who pauses for 90 days never sees it. The hint
// exists for familiarity, and `atl auth status` showing the last rotation
// and the date it computes to is the honest form of the same information.
func warnGrantAge(w io.Writer, ctxName string, p product.Product, pc *config.Product, now time.Time) {
	if pc == nil || pc.CredentialKind != kindAtlassianOAuth || pc.LastRotationAt == nil {
		return
	}
	if now.Sub(*pc.LastRotationAt) < auth.RotationHintAfter {
		return
	}
	lapses := auth.GrantLapsesAt(*pc.LastRotationAt)
	fmt.Fprintf(w, "atl: the %s OAuth grant in context %q was last refreshed on %s; unused, it lapses on %s (every use of atl resets that window)\n",
		p, ctxName, pc.LastRotationAt.Format("2006-01-02"), lapses.Format("2006-01-02"))
}
