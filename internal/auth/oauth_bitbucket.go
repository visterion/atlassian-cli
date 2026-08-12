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

// Bitbucket OAuth is a separate system from Atlassian 3LO (spec §2.1):
// consumers are registered in a Bitbucket workspace's own settings, not in
// the Atlassian Developer Console, and the two token endpoints are
// different hosts. A 3LO bearer token does not authenticate against
// api.bitbucket.org, and — the fact this file exists to respect — a
// Bitbucket access/refresh token pair is worthless against
// api.atlassian.com.
//
// Verified against the primary sources before this was written (project
// rule: evidence before design):
//
//   - Client authentication at the token endpoint: HTTP Basic auth with
//     "client_id:secret" (curl's "-u" flag), and the grant itself in an
//     application/x-www-form-urlencoded POST body — never JSON, and never
//     client_id/client_secret in the body. Both
//     https://developer.atlassian.com/cloud/bitbucket/oauth-2/ and
//     https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/
//     show the identical example, as one command line:
//     `curl -X POST -u "client_id:secret"
//     https://bitbucket.org/site/oauth2/access_token -d
//     grant_type=authorization_code -d code={code}`.
//     This is why Bitbucket cannot share oauth.go's exchange(): that
//     function posts a JSON body with client_id/client_secret as fields,
//     which is the Atlassian 3LO shape, not this one.
//   - Refresh tokens rotate on use: support.atlassian.com states "Once a
//     refresh token has been used to issue a new access token, a new
//     refresh token will be issued as part of the response. The existing
//     refresh token will expire shortly after and should not be used
//     again." — the same rotate-on-use behaviour as Atlassian 3LO, so the
//     persist-refresh-first ordering below matters here too.
//   - Access-token lifetime: support.atlassian.com ("Use OAuth on
//     Bitbucket Cloud") states "Our access tokens expire in two hours." —
//     matching the spec and the task brief. NOTE (open verification
//     point): developer.atlassian.com's REST API intro page
//     (https://developer.atlassian.com/cloud/bitbucket/oauth-2/) states
//     "Our access tokens expire in one hour" for what reads as the same
//     flow — an unresolved discrepancy between two Atlassian-owned pages.
//     atl does not hard-code either number into a credential's expiry:
//     the recorded expiry always comes from the token endpoint's own
//     expires_in field (persist, below), so this discrepancy has no
//     behavioural effect on atl itself. BitbucketAccessTokenLifetime
//     exists only as documentation of the two-hour figure the spec cites.
//   - Grant types offered: authorization_code (4.1), Client Credentials
//     (4.4, represents the consumer rather than an end user), and a
//     Bitbucket-specific JWT grant (urn:bitbucket:oauth2:jwt) for Connect
//     add-ons. The same page explicitly states "Implicit Grant (4.2) and
//     Resource Owner Password Credentials Grant (4.3) are no longer
//     supported." atl uses only authorization_code (login) and
//     refresh_token (rotation); the other two grant types are out of
//     scope for a CLI acting as a single end user.
const (
	// BitbucketTokenURL and BitbucketAuthorizeURL are Bitbucket's own OAuth
	// endpoints — a different host from the Atlassian 3LO ones
	// (AtlassianTokenURL, AtlassianAuthorizeURL in oauth_atlassian.go).
	BitbucketTokenURL     = "https://bitbucket.org/site/oauth2/access_token" // #nosec G101 -- OAuth token *endpoint* URL, not a credential
	BitbucketAuthorizeURL = "https://bitbucket.org/site/oauth2/authorize"

	// BitbucketAccessTokenLifetime documents the two-hour figure
	// support.atlassian.com states for a Bitbucket OAuth access token
	// (spec §2.1, brief). It is not used to compute any expiry — the
	// recorded expiry always comes from the token endpoint's own
	// expires_in — so it exists purely as a citable constant, not a
	// fallback.
	BitbucketAccessTokenLifetime = 2 * time.Hour
)

// BitbucketOAuthOptions is everything the Bitbucket OAuth authenticator
// needs. There is no Product field the way AtlassianOAuthOptions has one:
// Bitbucket OAuth only ever authenticates Bitbucket, so the option would be
// a constant nobody reads.
type BitbucketOAuthOptions struct {
	Context  string
	ClientID string

	Store store.Store
	State OAuthState

	// Lock acquires the cross-process credential lock and returns its
	// release function (spec §4.6), exactly as AtlassianOAuthOptions.Lock
	// does: rotating a refresh token unlocked can revoke the whole grant,
	// whichever system it belongs to.
	Lock func() (func(), error)

	Client   *http.Client
	TokenURL string
	// Allowlist gates the host the token endpoint may live on. Like the
	// Atlassian exchange, this one carries the client secret in a header
	// and the refresh token in the body, neither of which the transport's
	// own Authorization-header check would catch on a request the
	// application chose to make outside internal/transport. nil means the
	// fixed list, which already includes bitbucket.org
	// (internal/transport/allowlist.go); only a test replaces it.
	Allowlist transport.HostChecker
	Now       func() time.Time
	Stderr    io.Writer
}

type bitbucketOAuth struct {
	opts BitbucketOAuthOptions
	// fingerprint identifies the Bitbucket OAuth consumer whose grant this
	// is. The store key layout is grant-scoped exactly like the Atlassian
	// 3LO one (spec §4.4): atl:{context}:oauth:{fingerprint}:{kind}. There
	// is only one product behind it (Bitbucket), so unlike the Atlassian
	// authenticator there is no multi-product sharing to reason about.
	//
	// Reusing the identical key shape only pays off if the cmd-layer
	// callers that pick between the product-scoped and grant-scoped shape
	// (internal/cmd/oauth.go's credentialKeyFor, used by `atl auth
	// status`, `atl auth refresh` and `atl context delete --orphans`) know
	// to route bitbucket-oauth through it too — that check originally
	// tested only kindAtlassianOAuth, which made those commands look at
	// atl:{ctx}:bitbucket:{kind} (product-scoped) while this authenticator
	// reads and writes atl:{ctx}:oauth:{fp}:{kind}, so status reported
	// "stored: false" for a grant that was sitting in the keyring the
	// whole time (fix round 1, I-3). credentialKeyFor now checks both
	// OAuth kinds (isOAuthKind).
	fingerprint string

	mu sync.Mutex
	// memToken/memExpiry cache the access token for this process, exactly
	// as atlassianOAuth's do: the sole cache when the store refuses to
	// hold the access token (V-1), see persist.
	memToken  string
	memExpiry time.Time
}

// NewBitbucketOAuth builds the Bitbucket OAuth authenticator. It is
// bring-your-own-app: the consumer's client id comes from the context's
// config and its secret from the keyring — Bitbucket OAuth, like Atlassian
// 3LO, demands the client secret at every token exchange, so a publicly
// distributed binary cannot ship one.
func NewBitbucketOAuth(o BitbucketOAuthOptions) (Authenticator, error) {
	if o.Store == nil {
		return nil, exitcode.NewError(errors.New("a Bitbucket OAuth authenticator needs a credential store"))
	}
	if o.Lock == nil {
		return nil, exitcode.NewError(errors.New("a Bitbucket OAuth authenticator needs the cross-process lock: rotating a refresh token unlocked can revoke the whole grant"))
	}
	if o.ClientID == "" {
		return nil, exitcode.NewAuth(fmt.Errorf("context %q has no Bitbucket OAuth client id: run `%s`", o.Context, bitbucketOAuthLogin(o.Context, false)))
	}
	if o.Client == nil {
		o.Client = http.DefaultClient
	}
	if o.TokenURL == "" {
		o.TokenURL = BitbucketTokenURL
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
	return &bitbucketOAuth{opts: o, fingerprint: store.Fingerprint(o.ClientID)}, nil
}

func (a *bitbucketOAuth) Kind() string { return KindBitbucketOAuth }

func (a *bitbucketOAuth) Apply(r *http.Request) error {
	token, err := a.token(r.Context())
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	return nil
}

// token returns a usable access token, rotating the refresh token only when
// the cached one has run out — the same cache-first shape as
// atlassianOAuth.token, and for the same reason: without it, every atl
// invocation in a loop would be a fresh rotation.
func (a *bitbucketOAuth) token(ctx context.Context) (string, error) {
	if tok, ok := a.cached(); ok {
		return tok, nil
	}
	return a.rotate(ctx)
}

func (a *bitbucketOAuth) cached() (string, bool) {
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
		// A read failure is not proof the entry is absent (Task 8 review,
		// N-4): fall through to rotation rather than declare the grant
		// gone.
		return "", false
	}
	a.remember(tok, expiry)
	return tok, true
}

func (a *bitbucketOAuth) remember(token string, expiry time.Time) {
	a.mu.Lock()
	a.memToken, a.memExpiry = token, expiry
	a.mu.Unlock()
}

// rotate redeems the refresh token for a new access token and, because
// Bitbucket rotates refresh tokens on use exactly like Atlassian 3LO does,
// for a new refresh token too. It runs under the cross-process lock and
// re-reads the store after acquiring it, for the same race-avoidance reason
// atlassianOAuth.rotate does (spec §4.6).
func (a *bitbucketOAuth) rotate(ctx context.Context) (string, error) {
	unlock, err := a.opts.Lock()
	if err != nil {
		return "", exitcode.NewError(fmt.Errorf("waiting for the credential lock before refreshing the Bitbucket token: %w", err))
	}
	defer unlock()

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
	// Deferred across the exchange-and-persist window for the same reason
	// atlassianOAuth.rotate defers it: an interruption between redemption
	// and write-back would destroy the only valid refresh token (spec
	// §4.6).
	err = critical.Do(func() error {
		res, exErr := bitbucketExchange(ctx, a.opts.Client, a.opts.TokenURL, a.opts.Allowlist, a.opts.ClientID, secret, url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refresh},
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

// persist writes the rotation's results back. The refresh token is written
// first, exactly as atlassianOAuth.persist does: it is the only value whose
// loss cannot be repaired by another round trip, because the old one is
// already invalidated by the time this runs.
func (a *bitbucketOAuth) persist(res *TokenResponse) error {
	now := a.opts.Now()
	if res.RefreshToken != "" {
		if err := a.opts.Store.Set(a.key(store.KindRefresh), res.RefreshToken); err != nil {
			// --product bitbucket is not optional decoration here (fix
			// round 4, R3-2): a context is allowed to serve Jira over
			// Atlassian 3LO *and* Bitbucket over its own OAuth at once
			// (spec line 424), and on such a mixed context a bare
			// `atl login --renew --context X` takes internal/cmd's
			// Atlassian case and renews the 3LO grant while leaving
			// Bitbucket untouched — pinned by
			// TestLoginRenewOnAMixedContextStaysOnAtlassian3LO. At the
			// moment this message is printed the Bitbucket refresh token
			// has already been disabled by the rotation, so advice that
			// renews the wrong provider leaves the user locked out of
			// Bitbucket with nothing to show for it. --product bitbucket
			// selects the Bitbucket route on a mixed *and* on a pure
			// Bitbucket-OAuth context (TestLoginRenewProductBitbucketOn-
			// AMixedContextTakesBitbucketOAuthRoute).
			return exitcode.NewError(fmt.Errorf("the Bitbucket token endpoint issued a new refresh token for context %q but it could not be stored (%w); the previous one is now disabled, so run `atl login --renew --context %[1]s --product bitbucket`", a.opts.Context, err))
		}
	}

	expiresAt := now.Add(time.Duration(res.ExpiresIn) * time.Second)
	a.remember(res.AccessToken, expiresAt)

	// V-1 fallback (spec §9, §2.5, §4.4): if the access token does not fit
	// the keyring blob limit it stays in process memory only, the recorded
	// expiry is cleared so no other process trusts a cache that is not
	// there, and every invocation pays one extra rotation.
	cachedExpiry := expiresAt
	if err := a.opts.Store.Set(a.key(store.KindAccess), res.AccessToken); err != nil {
		cachedExpiry = time.Time{}
		fmt.Fprintf(a.opts.Stderr, "atl: the Bitbucket access token for context %q could not be cached (%v); it is kept in memory for this run only, so every invocation will refresh again\n", a.opts.Context, err)
		_ = a.opts.Store.Delete(a.key(store.KindAccess))
	}

	if a.opts.State != nil {
		if err := a.opts.State.Record(cachedExpiry, now); err != nil {
			return exitcode.NewError(fmt.Errorf("recording the Bitbucket token rotation for context %q: %w", a.opts.Context, err))
		}
	}
	return nil
}

// mustGet reads a stored secret and keeps "absent" and "unreadable" apart,
// for the same reason atlassianOAuth.mustGet does: reporting a keyring that
// merely errored as "not logged in" is destructive advice.
func (a *bitbucketOAuth) mustGet(kind store.Kind, what string) (string, error) {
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
		return "", exitcode.NewAuth(fmt.Errorf("the stored Bitbucket %s for context %q is empty: run `%s`", what, a.opts.Context, bitbucketOAuthLogin(a.opts.Context, a.opts.ClientID != "")))
	case errors.Is(err, store.ErrNotFound):
		return "", exitcode.NewAuth(fmt.Errorf("no Bitbucket %s stored for context %q: run `%s`", what, a.opts.Context, bitbucketOAuthLogin(a.opts.Context, a.opts.ClientID != "")))
	default:
		return "", exitcode.NewError(fmt.Errorf("reading the stored Bitbucket %s for context %q: %w (this is a store failure, not a missing credential)", what, a.opts.Context, err))
	}
}

func (a *bitbucketOAuth) key(kind store.Kind) string {
	return store.OAuthKey(a.opts.Context, a.fingerprint, kind)
}

// bitbucketExchange posts a grant to the Bitbucket OAuth token endpoint.
// Unlike oauth.go's exchange (Atlassian 3LO: a JSON body carrying
// client_id and client_secret as fields), Bitbucket authenticates the
// client with HTTP Basic auth and takes the grant as an
// application/x-www-form-urlencoded body — see the package doc comment
// above for the verified citations. Sharing a single exchange function
// between the two would mean one of them sends a wire format its endpoint
// does not accept.
func bitbucketExchange(ctx context.Context, c *http.Client, tokenURL string, allow transport.HostChecker, clientID, clientSecret string, params url.Values) (*TokenResponse, error) {
	if tokenURL == "" {
		tokenURL = BitbucketTokenURL
	}
	if c == nil {
		c = http.DefaultClient
	}
	if allow == nil {
		allow = transport.Allowlist{}
	}
	// Checked before anything is sent, exactly like oauth.go's exchange:
	// this request carries the client secret in its Authorization header
	// and the refresh token in its body, so a rejected host must never see
	// either.
	if err := checkTokenEndpointHost(tokenURL, allow); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.Do(req)
	if err != nil {
		// No HTTP response at all: connectivity, not authentication. Exit
		// 4 is reserved exclusively for authentication (spec §3.4).
		return nil, exitcode.NewError(fmt.Errorf("reaching the token endpoint %s: %w", tokenURL, err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, exitcode.NewError(fmt.Errorf("reading the token endpoint response: %w", err))
	}
	// bitbucketReloginHint, not Atlassian's: a rejected Bitbucket
	// credential must point at the command that actually reaches
	// Bitbucket's own OAuth route (fix round 3, NEW-3).
	return parseTokenExchangeResponse(tokenURL, resp.StatusCode, raw, bitbucketReloginHint)
}

// bitbucketReloginHint is the command bitbucketExchange's own
// credential-rejection message points at: `atl login --oauth` alone
// reaches Atlassian 3LO (internal/cmd/auth.go's dispatch), never this
// provider, so the hint has to spell out --product bitbucket too.
const bitbucketReloginHint = "atl login --oauth --product bitbucket"

// ExchangeBitbucketAuthorizationCode turns the code from the browser
// redirect into the first token pair — the login half of the same endpoint
// the rotation uses.
func ExchangeBitbucketAuthorizationCode(ctx context.Context, c *http.Client, tokenURL string, allow transport.HostChecker, clientID, clientSecret, code, redirectURI string) (*TokenResponse, error) {
	params := url.Values{"grant_type": {"authorization_code"}, "code": {code}}
	if redirectURI != "" {
		params.Set("redirect_uri", redirectURI)
	}
	return bitbucketExchange(ctx, c, tokenURL, allow, clientID, clientSecret, params)
}

// BuildBitbucketAuthorizeURL builds the browser URL for the Bitbucket OAuth
// consent screen. Unlike AuthorizeURL (oauth_atlassian.go), there is no
// "audience" parameter — that is an Atlassian 3LO concept — and no
// "prompt=consent": Bitbucket's authorize endpoint does not document one,
// and atl does not invent authorize-URL parameters no primary source
// verifies (project rule: evidence before design).
func BuildBitbucketAuthorizeURL(authorizeURL, clientID string, scopes []string, redirectURI, state string) string {
	if authorizeURL == "" {
		authorizeURL = BitbucketAuthorizeURL
	}
	q := url.Values{}
	q.Set("client_id", clientID)
	q.Set("response_type", "code")
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	if redirectURI != "" {
		q.Set("redirect_uri", redirectURI)
	}
	if state != "" {
		q.Set("state", state)
	}
	return authorizeURL + "?" + q.Encode()
}
