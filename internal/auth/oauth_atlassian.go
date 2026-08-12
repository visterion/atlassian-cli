package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/critical"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

const (
	// AtlassianTokenURL and AtlassianAuthorizeURL are the 3LO endpoints
	// (spec §2.1). They are Jira/Confluence only: Bitbucket OAuth is a
	// separate system with its own consumers and its own endpoints, and a
	// 3LO bearer token does not authenticate against api.bitbucket.org.
	AtlassianTokenURL     = "https://auth.atlassian.com/oauth/token" // #nosec G101 -- OAuth token *endpoint* URL, not a credential
	AtlassianAuthorizeURL = "https://auth.atlassian.com/authorize"

	// AtlassianAudience is the fixed audience of the 3LO authorize call.
	AtlassianAudience = "api.atlassian.com"

	// OfflineAccessScope is what makes Atlassian issue a refresh token at
	// all. Without it the login succeeds and every invocation an hour later
	// fails, which is the worst possible time to find out.
	OfflineAccessScope = "offline_access"

	// accessTokenSkew is subtracted from the recorded expiry before the
	// cached access token is considered usable, so a token that would
	// expire mid-request is refreshed instead (spec §4.4).
	accessTokenSkew = 60 * time.Second

	// RefreshInactivityWindow is the documented 90-day window a 3LO refresh
	// token survives without being used; every use resets it (spec §2.1).
	// There is no documented *absolute* maximum, so this is the only
	// deadline atl can compute — and it is a deadline that moves.
	RefreshInactivityWindow = 90 * 24 * time.Hour

	// RotationHintAfter is when the §3.5 stderr hint starts appearing. Its
	// stated purpose is familiarity, not a threshold: a reliable expiry
	// warning is structurally impossible, because the window only runs
	// while atl is *not* used and any invocation that could warn has
	// already reset it.
	RotationHintAfter = 60 * 24 * time.Hour
)

// OAuthState is the durable metadata an OAuth credential needs that is not
// itself a secret: when the cached access token expires. It lives in the
// config file rather than in the keyring, because a Windows credential
// blob is capped at 2560 bytes and must hold nothing but the bare token
// (spec §2.5, §4.4).
//
// Both methods are called with the cross-process lock held (spec §4.6)
// except for the first AccessExpiry of an invocation, which is the
// lock-free fast path. Implementations must therefore not take that lock
// themselves — doing so would deadlock the rotation against itself.
type OAuthState interface {
	// AccessExpiry returns the recorded expiry of the cached access token,
	// or the zero time when none is recorded.
	AccessExpiry() (time.Time, error)
	// Record persists the new expiry and the moment the refresh token was
	// rotated. A zero accessExpiresAt means "there is no usable cached
	// access token", which is how the V-1 fallback below stays honest.
	Record(accessExpiresAt, rotatedAt time.Time) error
}

// AtlassianOAuthOptions is everything the authenticator needs. It is a
// struct rather than a long parameter list because the cmd layer builds it
// from four different sources (config, store, lock, transport).
type AtlassianOAuthOptions struct {
	Context  string
	Product  string
	ClientID string

	Store store.Store
	State OAuthState

	// Lock acquires the cross-process credential lock and returns its
	// release function (spec §4.6). A timeout here is exit 1, never exit 4.
	Lock func() (func(), error)

	Client   *http.Client
	TokenURL string
	// Allowlist gates the host the token endpoint may live on. The
	// exchange carries the client secret and the refresh token in its JSON
	// *body*, so the transport's own check — which only looks at requests
	// with an Authorization header — never sees the most credential-bearing
	// request in the program (§4.5). nil means the fixed list, which is
	// what ships; only a test replaces it, and only together with TokenURL.
	Allowlist transport.HostChecker
	Now       func() time.Time
	Stderr    io.Writer
}

type atlassianOAuth struct {
	opts AtlassianOAuthOptions
	// fingerprint identifies the app whose grant this is. It, and not the
	// product, scopes the stored keys: one 3LO grant covers Jira and
	// Confluence together (store.OAuthKey).
	fingerprint string

	mu sync.Mutex
	// memToken/memExpiry cache the access token for this process. They are
	// also the sole cache when the store refuses to hold the access token
	// (V-1); see persist.
	memToken  string
	memExpiry time.Time
}

// NewAtlassianOAuth builds the 3LO authenticator (spec §4.3). It is
// bring-your-own-app: the client id comes from the context's config and
// the client secret from the keyring, because Atlassian 3LO has neither
// PKCE nor a device flow and demands client_secret at every token
// exchange — so a publicly distributed binary cannot ship one (spec §2.1).
func NewAtlassianOAuth(o AtlassianOAuthOptions) (Authenticator, error) {
	if o.Store == nil {
		return nil, exitcode.NewError(errors.New("an OAuth authenticator needs a credential store"))
	}
	if o.Lock == nil {
		return nil, exitcode.NewError(errors.New("an OAuth authenticator needs the cross-process lock: rotating a refresh token unlocked can revoke the whole grant"))
	}
	if o.ClientID == "" {
		return nil, exitcode.NewAuth(fmt.Errorf("context %q has no OAuth client id for %s: run `%s`", o.Context, o.Product, atlassianOAuthLogin(o.Context, o.Product, false)))
	}
	if o.Client == nil {
		o.Client = http.DefaultClient
	}
	if o.TokenURL == "" {
		o.TokenURL = AtlassianTokenURL
	}
	if o.Allowlist == nil {
		o.Allowlist = transport.Allowlist{}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	return &atlassianOAuth{opts: o, fingerprint: store.Fingerprint(o.ClientID)}, nil
}

func (a *atlassianOAuth) Kind() string { return KindAtlassianOAuth }

func (a *atlassianOAuth) Apply(r *http.Request) error {
	token, err := a.token(r.Context())
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	return nil
}

// token returns a usable access token, rotating the refresh token only
// when the cached one has run out (spec §4.4). The cache is the whole
// point: without it, fifty atl invocations in a loop would be fifty
// rotations — fifty round trips to auth.atlassian.com and fifty windows in
// which a crash between exchange and write-back destroys the only valid
// refresh token.
func (a *atlassianOAuth) token(ctx context.Context) (string, error) {
	if tok, ok := a.cached(); ok {
		return tok, nil
	}
	return a.rotate(ctx)
}

// cached returns the access token this process may still use, from memory
// or from the store, together with whether it is usable at all.
func (a *atlassianOAuth) cached() (string, bool) {
	now := a.opts.Now()

	a.mu.Lock()
	memToken, memExpiry := a.memToken, a.memExpiry
	a.mu.Unlock()
	if memToken != "" && now.Before(memExpiry.Add(-accessTokenSkew)) {
		return memToken, true
	}

	if a.opts.State == nil {
		return "", false
	}
	expiry, err := a.opts.State.AccessExpiry()
	if err != nil || expiry.IsZero() || !now.Before(expiry.Add(-accessTokenSkew)) {
		return "", false
	}
	tok, err := a.opts.Store.Get(a.key(store.KindAccess))
	if err == nil && tok != "" {
		transport.RegisterSecret(tok)
	}
	if err != nil || tok == "" {
		// A read failure is not proof the entry is absent, so nothing is
		// deleted here and no verdict is drawn about being logged in
		// (Task 8 review, N-4). Falling through to rotation is safe under
		// both readings: it derives a fresh access token either way.
		return "", false
	}
	a.remember(tok, expiry)
	return tok, true
}

func (a *atlassianOAuth) remember(token string, expiry time.Time) {
	a.mu.Lock()
	a.memToken, a.memExpiry = token, expiry
	a.mu.Unlock()
}

// rotate redeems the refresh token for a new access token — and, because
// Atlassian rotates refresh tokens, for a new refresh token too (spec
// §2.1). It runs under the cross-process lock and re-reads the store after
// acquiring it, because the common case for two concurrent atl processes
// is that the other one has already done the work (spec §4.6).
func (a *atlassianOAuth) rotate(ctx context.Context) (string, error) {
	unlock, err := a.opts.Lock()
	if err != nil {
		// Exit 1, never exit 4: a script reacting to exit 4 with `atl
		// login` must not start a browser flow because another atl process
		// held the lock for a moment (spec §3.4, §4.6).
		return "", exitcode.NewError(fmt.Errorf("waiting for the credential lock before refreshing the %s token: %w", a.opts.Product, err))
	}
	defer unlock()

	// Re-read: usually the other process already refreshed and this
	// exchange is unnecessary.
	if tok, ok := a.cached(); ok {
		return tok, nil
	}

	refresh, err := a.mustGet(store.KindRefresh, "refresh token")
	if err != nil {
		return "", err
	}
	secret, err := a.mustGet(store.KindClientSecret, "OAuth client secret")
	if err != nil {
		return "", err
	}

	var token string
	// Everything from here to the end of persist is the window in which an
	// interruption destroys the only valid refresh token, so signals are
	// deferred across it (spec §4.6). What that does NOT cover: SIGKILL, an
	// OOM kill or a power cut. Against those the only thing standing is
	// Atlassian's documented 10-minute reuse leeway, which may still accept
	// the old refresh token on a retry — a safety net, not a closed window,
	// and it is written down here so nobody mistakes it for one.
	err = critical.Do(func() error {
		res, exErr := exchange(ctx, a.opts.Client, a.opts.TokenURL, a.opts.Allowlist, map[string]string{
			"grant_type":    "refresh_token",
			"client_id":     a.opts.ClientID,
			"client_secret": secret,
			"refresh_token": refresh,
		})
		if exErr != nil {
			return exErr
		}
		token = res.AccessToken
		return a.persist(res)
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// persist writes the rotation's results back. Order matters: the refresh
// token is written first, because it is the only value whose loss cannot
// be repaired by another round trip — the old one is already disabled by
// the time this runs.
func (a *atlassianOAuth) persist(res *TokenResponse) error {
	now := a.opts.Now()
	if res.RefreshToken != "" {
		if err := a.opts.Store.Set(a.key(store.KindRefresh), res.RefreshToken); err != nil {
			// --context, because a.opts.Context is right here and the
			// user's current context need not be the one whose grant just
			// rotated (fix round 5, NEW-6); --product for the same reason
			// the Bitbucket provider's counterpart carries it: a context
			// may serve several products across two OAuth systems (spec
			// line 424), and only the named product picks this grant.
			return exitcode.NewError(fmt.Errorf("the token endpoint issued a new refresh token for %s but it could not be stored (%w); the previous one is now disabled, so retry within Atlassian's 10-minute reuse leeway or run `atl login --renew --context %s --product %[1]s`", a.opts.Product, err, a.opts.Context))
		}
	}

	expiresAt := now.Add(time.Duration(res.ExpiresIn) * time.Second)
	a.remember(res.AccessToken, expiresAt)

	// V-1 (spec §9, blocking): whether a real Atlassian access token fits
	// the Windows Credential Manager's 2560-byte blob limit (§2.5) has not
	// been measured — there are no credentials in the build environment.
	// This Set is the line that would fail if it does not fit, and the
	// documented fallback is exactly what happens below: the token stays in
	// process memory, the recorded expiry is cleared so no *other* process
	// trusts a cache that is not there, and the cost is one rotation per
	// invocation. internal/auth/oauth_integration_test.go measures the real
	// sizes when ATL_IT_* are set.
	cachedExpiry := expiresAt
	if err := a.opts.Store.Set(a.key(store.KindAccess), res.AccessToken); err != nil {
		cachedExpiry = time.Time{}
		fmt.Fprintf(a.opts.Stderr, "atl: the %s access token could not be cached (%v); it is kept in memory for this run only, so every invocation will refresh again\n", a.opts.Product, err)
		// Drop whatever stale token is still under that key: keeping it
		// while the recorded expiry says "nothing cached" is harmless, but
		// removing it keeps the two halves of the cache from disagreeing.
		// This is not the "a read failure is not an absence" trap: an
		// access token is derivable from the refresh token that was just
		// written successfully, so nothing irreplaceable is at stake.
		_ = a.opts.Store.Delete(a.key(store.KindAccess))
	}

	if a.opts.State != nil {
		if err := a.opts.State.Record(cachedExpiry, now); err != nil {
			return exitcode.NewError(fmt.Errorf("recording the %s token rotation: %w", a.opts.Product, err))
		}
	}
	return nil
}

// mustGet reads a stored secret and keeps "absent" and "unreadable"
// apart. Reporting a keyring that errors as "not logged in" is the exact
// mistake that made `atl auth status` lie in Task 8: exit 4 tells the user
// to log in again, which is wrong and destructive advice when the
// credential is sitting there behind a locked keyring.
func (a *atlassianOAuth) mustGet(kind store.Kind, what string) (string, error) {
	v, err := a.opts.Store.Get(a.key(kind))
	switch {
	case err == nil && v != "":
		// A credential coming out of the store is registered the moment it
		// is read (spec §4.5, final review I-1): Redact can only mask what
		// it has been told about, and until this line the refresh token and
		// the client secret were told to nobody.
		transport.RegisterSecret(v)
		return v, nil
	case err == nil:
		return "", exitcode.NewAuth(fmt.Errorf("the stored %s for %s in context %q is empty: run `%s`", what, a.opts.Product, a.opts.Context, atlassianOAuthLogin(a.opts.Context, a.opts.Product, a.opts.ClientID != "")))
	case errors.Is(err, store.ErrNotFound):
		return "", exitcode.NewAuth(fmt.Errorf("no %s stored for %s in context %q: run `%s`", what, a.opts.Product, a.opts.Context, atlassianOAuthLogin(a.opts.Context, a.opts.Product, a.opts.ClientID != "")))
	default:
		return "", exitcode.NewError(fmt.Errorf("reading the stored %s for %s in context %q: %w (this is a store failure, not a missing credential — do not assume you are logged out)", what, a.opts.Product, a.opts.Context, err))
	}
}

func (a *atlassianOAuth) key(kind store.Kind) string {
	return store.OAuthKey(a.opts.Context, a.fingerprint, kind)
}

// ExchangeAuthorizationCode turns the code from the browser redirect into
// the first token pair. It is the login half of the same endpoint the
// rotation uses, and it is here rather than in internal/cmd so that both
// halves speak to the token endpoint through one implementation.
func ExchangeAuthorizationCode(ctx context.Context, c *http.Client, tokenURL string, allow transport.HostChecker, clientID, clientSecret, code, redirectURI string) (*TokenResponse, error) {
	if tokenURL == "" {
		tokenURL = AtlassianTokenURL
	}
	if c == nil {
		c = http.DefaultClient
	}
	if allow == nil {
		allow = transport.Allowlist{}
	}
	return exchange(ctx, c, tokenURL, allow, map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     clientID,
		"client_secret": clientSecret,
		"code":          code,
		"redirect_uri":  redirectURI,
	})
}

// AuthorizeURL builds the browser URL for the 3LO consent screen. state is
// the CSRF value the caller must compare against the one that comes back.
//
// prompt=consent is deliberate: without it Atlassian can silently reuse an
// existing grant with the scopes it was originally given, so a login that
// adds a scope would appear to succeed and then 403 on the first call.
func AuthorizeURL(authorizeURL, clientID string, scopes []string, redirectURI, state string) string {
	if authorizeURL == "" {
		authorizeURL = AtlassianAuthorizeURL
	}
	q := url.Values{}
	q.Set("audience", AtlassianAudience)
	q.Set("client_id", clientID)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("response_type", "code")
	q.Set("prompt", "consent")
	return authorizeURL + "?" + q.Encode()
}

// EnsureOfflineAccess appends the offline_access scope when it is missing.
// Without it Atlassian issues no refresh token, the login still looks like
// it worked, and the context dies an hour later with no way back except a
// full re-login (spec §2.1).
func EnsureOfflineAccess(scopes []string) []string {
	for _, s := range scopes {
		if s == OfflineAccessScope {
			return scopes
		}
	}
	return append(append([]string{}, scopes...), OfflineAccessScope)
}

// GrantLapsesAt is when an untouched 3LO grant stops working: the last
// rotation plus the 90-day inactivity window (spec §2.1). Every use of the
// refresh token moves it, which is why atl reports the computed date
// instead of pretending to warn ahead of it (spec §3.5).
func GrantLapsesAt(lastRotation time.Time) time.Time {
	return lastRotation.Add(RefreshInactivityWindow)
}
