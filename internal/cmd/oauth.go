package cmd

import (
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/transport"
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

	// bitbucketOAuthTokenURL, bitbucketOAuthAuthorizeURL and
	// bitbucketOAuthTokenHosts are Bitbucket OAuth's own endpoints and
	// allowlist, indirected for the same reason and in the same way as the
	// Atlassian trio above: a test points them at an httptest server,
	// nothing in the shipped CLI ever changes them, and there is
	// deliberately no flag or environment variable that does.
	bitbucketOAuthTokenURL     = auth.BitbucketTokenURL
	bitbucketOAuthAuthorizeURL = auth.BitbucketAuthorizeURL
	bitbucketOAuthTokenHosts   transport.HostChecker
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
// which: an API token is product-scoped, while an OAuth grant — Atlassian
// 3LO or Bitbucket OAuth alike — is scoped to the app (store.OAuthKey).
// Every command that reaches into the store for a product — status,
// logout, refresh — has to ask this rather than assume, or it reports and
// deletes keys nothing ever wrote.
//
// Both OAuth kinds share this condition, not just kindAtlassianOAuth: a
// bitbucket-oauth context's authenticator (auth.NewBitbucketOAuth) reads
// and writes store.OAuthKey exactly like the Atlassian one does (its own
// doc comment says so), so a status/logout/refresh path that only checked
// kindAtlassianOAuth would look at the wrong key — atl auth status would
// report "stored: false" for a grant that is really sitting in the
// keyring, and a refresh/delete would touch a product-scoped key nothing
// ever wrote (fix round 1, I-3).
func credentialKeyFor(name string, cc *config.Context, p product.Product, kind store.Kind) string {
	pc := productConfig(cc, p)
	if isOAuthKind(pc.CredentialKind) && pc.OAuth != nil && pc.OAuth.ClientID != "" {
		return store.OAuthKey(name, store.Fingerprint(pc.OAuth.ClientID), kind)
	}
	return store.Key(name, string(p), kind)
}

// isOAuthKind reports whether kind uses the grant-scoped store.OAuthKey
// layout rather than the product-scoped one — true for both OAuth
// providers atl ships (spec §4.4).
func isOAuthKind(kind string) bool {
	return kind == kindAtlassianOAuth || kind == kindBitbucketOAuth
}

// newAtlassianOAuth builds the 3LO authenticator for one product of one
// context out of the config, the credential store and the cross-process
// lock.
func newAtlassianOAuth(cmd *cobra.Command, name string, cc *config.Context, p product.Product, policy siteBindingPolicy) (auth.Authenticator, error) {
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
		return nil, exitcode.NewAuth(fmt.Errorf("context %q has no OAuth client id recorded for %s: run `atl login --oauth --context %[1]s --product %[2]s --client-id <id> --client-secret-stdin`", name, p))
	}
	st, err := openStoreFor(cmd, cc)
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	// The 3LO access token is a bearer token: whoever receives it can use
	// it. A rewritten `site` cannot move the *gateway* base a 3LO token
	// resolves to, but it does decide which hosts the transport allowlist
	// accepts (transport.Allowlist below), which is enough to matter — so
	// this grant is bound to its site exactly like an API token (C-1).
	if err := verifySiteBinding(st, name, cc, p, policy); err != nil {
		return nil, err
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

// newBitbucketOAuth builds the Bitbucket OAuth authenticator for one
// context, mirroring newAtlassianOAuth above. There is no per-product
// dispatch inside it the way the Atlassian one has: Bitbucket OAuth only
// ever authenticates the bitbucket product, so p is checked once, up
// front, rather than threaded through.
func newBitbucketOAuth(cmd *cobra.Command, name string, cc *config.Context, p product.Product, policy siteBindingPolicy) (auth.Authenticator, error) {
	if p != product.Bitbucket {
		// Symmetric with newAtlassianOAuth's rejection of Bitbucket: a
		// context that configured credential_kind: bitbucket-oauth on any
		// product other than bitbucket asked for something that does not
		// exist, and failing loudly here is better than a silent no-op.
		return nil, exitcode.NewError(fmt.Errorf("context %q uses Bitbucket OAuth for %s, but Bitbucket OAuth only ever authenticates bitbucket", name, p))
	}
	pc := productConfig(cc, product.Bitbucket)
	if pc.OAuth == nil || pc.OAuth.ClientID == "" {
		// --oauth --bitbucket-workspace <workspace> alone reaches
		// runOAuthLogin (Atlassian 3LO), not the Bitbucket route:
		// oauthTargetsBitbucketOnly dispatches on --product bitbucket, not
		// on --bitbucket-workspace being present (fix round 2, N-2 — the
		// I-2 defect reappeared here because this message lives in a
		// different file, oauth.go, from the ones I-2 originally fixed in
		// oauth_bitbucket.go).
		return nil, exitcode.NewAuth(fmt.Errorf("context %q has no Bitbucket OAuth client id recorded: run `atl login --oauth --context %[1]s --product bitbucket --client-id <id> --client-secret-stdin --bitbucket-workspace <workspace>`", name))
	}
	st, err := openStoreFor(cmd, cc)
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	// Bound like every other stored credential (C-1). A Bitbucket grant
	// never resolves against the site, so the binding of a Bitbucket-only
	// context is usually "no site" — which is exactly the value a rewritten
	// `site` field stops matching.
	if err := verifySiteBinding(st, name, cc, p, policy); err != nil {
		return nil, err
	}
	path, err := config.Path()
	if err != nil {
		return nil, exitcode.NewError(fmt.Errorf("locating the config file: %w", err))
	}
	dir := filepath.Dir(path)

	// allow has to satisfy two independent checks with the *same* verdict:
	// auth.bitbucketExchange's own checkTokenEndpointHost (the Allowlist
	// field below), and internal/transport's own hostCheckingTransport,
	// which inspects every request this Client makes that carries an
	// Authorization header. Unlike the Atlassian 3LO exchange — a JSON
	// body with no Authorization header at all, so the transport-level
	// check never fires for it — Bitbucket's exchange authenticates with
	// HTTP Basic auth (oauth_bitbucket.go), which *does* carry one.
	//
	// The fallback is transport.Allowlist{} — a concrete, non-nil
	// HostChecker whose zero SiteHost still allows every fixedHosts entry
	// (bitbucket.org included, internal/transport/allowlist.go) — never
	// transport.Allowlist{SiteHost: cc.Site}: cc.Site is meaningless for
	// the *Bitbucket* token endpoint (it names an Atlassian site, and is
	// frequently empty for a Bitbucket-only context in the first place),
	// and login_oauth.go's runBitbucketOAuthLogin uses the same
	// transport.Allowlist{} fallback for its own client (fix round 2,
	// N-4: the two used to disagree — this one fell back to
	// {SiteHost: cc.Site}, which additionally, if cc.Site happened to be
	// set, would have accepted any *.atlassian.net host as a legal
	// Bitbucket token endpoint; not exploitable today, since
	// bitbucketOAuthTokenURL is a package var with no flag or env
	// override, but there is no reason for the two call sites to differ).
	allow := bitbucketOAuthTokenHosts
	if allow == nil {
		allow = transport.Allowlist{}
	}

	return auth.NewBitbucketOAuth(auth.BitbucketOAuthOptions{
		Context:  name,
		ClientID: pc.OAuth.ClientID,
		Store:    st,
		State:    configOAuthState{path: path, context: name, product: string(product.Bitbucket)},
		Lock: func() (func(), error) {
			return config.LockTimeout(dir, rotationLockTimeout)
		},
		TokenURL:  bitbucketOAuthTokenURL,
		Allowlist: allow,
		Client:    transport.New(transport.Options{Allowlist: allow}),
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
