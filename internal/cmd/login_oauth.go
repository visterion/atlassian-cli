package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/secretenv"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// defaultRedirectURI is the loopback address the browser comes back to.
// It has to be registered verbatim in the Developer Console, which is why
// it is a fixed default rather than an ephemeral port: a port picked at
// random would have to be registered anew on every login.
const defaultRedirectURI = "http://localhost:8976/callback"

// browserFlowTimeout bounds the wait for the redirect. Someone who has
// walked away should get a message and exit 2, not a process that lives
// forever holding a listening socket. It is a variable so a test that
// asserts a *rejection* before the flow ever starts fails in milliseconds
// instead of waiting out the real timeout.
var browserFlowTimeout = 5 * time.Minute

// defaultScopes are the classic 3LO scopes each product needs for the
// read-only commands atl ships. They are a starting point, not a claim
// about what every future command will need: --scope replaces them
// wholesale, and offline_access is added either way.
var defaultScopes = map[product.Product][]string{
	product.Jira:       {"read:jira-work", "read:jira-user"},
	product.Confluence: {"read:confluence-content.all", "read:confluence-space.summary"},
}

// browserOpener is indirected so tests can stand in for the browser: the
// substitute performs the redirect request itself, which is the only way
// to exercise the whole login without a human and a real Atlassian app.
var browserOpener = openBrowser

// runOAuthLogin performs the Atlassian 3LO authorization-code flow and
// writes down everything it learns, so no later invocation has to probe or
// exchange anything again (spec §3.5, §4.4).
//
// Bring-your-own-app is not a design preference: Atlassian 3LO has no PKCE
// and no device flow, and demands client_secret at the token exchange, so a
// publicly distributed binary cannot ship one (spec §2.1). The user
// registers an app once and supplies the id and secret here.
func runOAuthLogin(cmd *cobra.Command, f *loginFlags) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}
	name, existing, err := loginContext(cmd, cfg, f)
	if err != nil {
		return err
	}
	sel, err := storeSelection(cmd, contextStoreMode(existing))
	if err != nil {
		return exitcode.NewError(err)
	}

	site := firstNonEmpty(f.site, contextSite(existing))
	cloudID := firstNonEmpty(f.cloudID, contextCloudID(existing))
	email := firstNonEmpty(f.email, contextEmail(existing))

	products, err := oauthProducts(f, existing)
	if err != nil {
		return err
	}
	if site == "" && cloudID == "" {
		//lint:ignore ST1005 message starts with the product's proper noun
		return exitcode.NewError(errors.New("Atlassian OAuth needs the site to derive its cloud id: pass --site acme.atlassian.net (or --cloud-id)"))
	}

	clientID := firstNonEmpty(f.clientID, existingClientID(existing, products))
	if clientID == "" && stdinIsTerminal() {
		clientID, err = promptFor(cmd, "OAuth client id (from the Atlassian Developer Console): ")
		if err != nil {
			return err
		}
	}
	if clientID == "" {
		//lint:ignore ST1005 message starts with the product's proper noun
		return exitcode.NewError(errors.New("Atlassian OAuth is bring-your-own-app: pass --client-id (Atlassian 3LO has no PKCE and no device flow, so atl cannot ship one)"))
	}

	scopes := auth.EnsureOfflineAccess(oauthScopes(f, existing, products))
	redirectURI := f.redirectURI
	if redirectURI == "" {
		redirectURI = defaultRedirectURI
	}

	// Open the store before asking for anything, for the same reason the
	// API-token path does: a machine without a usable keyring must fail
	// with the two documented ways out (spec §4.4), not after the user has
	// clicked through a browser flow.
	st, err := openStore(sel)
	if err != nil {
		return exitcode.NewError(err)
	}

	secret, err := readClientSecret(cmd, f, oauthTokenURL)
	if err != nil {
		return err
	}

	client := transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: site}})
	if site != "" && cloudID == "" {
		cloudID, err = fetchCloudID(cmd.Context(), client, "https://"+site)
		if err != nil {
			return exitcode.NewError(err)
		}
	}

	code, err := authorizeInBrowser(cmd, redirectURI, f.noBrowser, func(state string) string {
		return auth.AuthorizeURL(oauthAuthorizeURL, clientID, scopes, redirectURI, state)
	})
	if err != nil {
		return err
	}

	res, err := auth.ExchangeAuthorizationCode(cmd.Context(), client, oauthTokenURL, oauthTokenHosts, clientID, secret, code, redirectURI)
	if err != nil {
		return err
	}
	if res.RefreshToken == "" {
		// Without a refresh token the login looks like it worked and the
		// context dies an hour later with no way back. Failing here, while
		// the user is still in front of the browser, is the kinder answer.
		return exitcode.NewError(fmt.Errorf("the token endpoint returned no refresh token: the app must be authorised with the %s scope, and the granted scopes were %q", auth.OfflineAccessScope, res.Scope))
	}

	now := timeNow()
	accessExpiry := now.Add(time.Duration(res.ExpiresIn) * time.Second).UTC()

	// One grant, one set of keys, however many products it covers. Writing
	// it per product is what made the first rotation leave the other
	// product holding a deactivated refresh token (store.OAuthKey).
	fingerprint := store.Fingerprint(clientID)
	var undo storeUndo
	cachedAccess := true
	if err := undo.set(st, store.OAuthKey(name, fingerprint, store.KindRefresh), res.RefreshToken); err != nil {
		undo.rollback(st)
		return exitcode.NewError(fmt.Errorf("storing the refresh token: %w", err))
	}
	if err := undo.set(st, store.OAuthKey(name, fingerprint, store.KindClientSecret), secret); err != nil {
		undo.rollback(st)
		// The secret is not optional: every refresh needs it, so a login
		// that cannot store it produces a context that dies at the first
		// rotation (spec §4.4).
		return exitcode.NewError(fmt.Errorf("storing the OAuth client secret: %w", err))
	}
	// The site this grant was authorised for, recorded next to it (C-1).
	if err := recordSiteBinding(&undo, st, store.OAuthKey(name, fingerprint, store.KindSiteBinding), site); err != nil {
		undo.rollback(st)
		return exitcode.NewError(fmt.Errorf("recording the site the OAuth grant belongs to: %w", err))
	}
	// V-1 (spec §9): if a real access token exceeds the keyring's
	// 2560-byte blob limit this Set fails, and the documented fallback
	// applies — no cached access token, one rotation per invocation. That
	// is a degradation, not a failed login, so it is reported and the login
	// continues.
	if err := undo.set(st, store.OAuthKey(name, fingerprint, store.KindAccess), res.AccessToken); err != nil {
		cachedAccess = false
		fmt.Fprintf(cmd.ErrOrStderr(), "atl: the access token could not be cached (%v); every invocation will refresh instead\n", err)
	}

	err = withConfig(func(cfg *config.File, _ string) error {
		cc := cfg.Contexts[name]
		if cc == nil {
			cc = &config.Context{}
			cfg.Contexts[name] = cc
		}
		cc.Site = site
		cc.CloudID = cloudID
		cc.Store = sel.Mode
		if email != "" {
			// Not used by OAuth itself; kept so a context that also holds
			// an API token for another product does not lose it.
			cc.Email = email
		}
		if cc.Products == nil {
			cc.Products = map[string]*config.Product{}
		}
		for _, p := range products {
			pc := cc.Products[string(p)]
			if pc == nil {
				pc = &config.Product{}
				cc.Products[string(p)] = pc
			}
			pc.CredentialKind = kindAtlassianOAuth
			// A 3LO token is always a gateway token (spec §2.2), so the
			// probe does not apply and any recorded api-token answer would
			// be misleading from here on.
			pc.TokenBase = ""
			pc.OAuth = &config.OAuthSpec{ClientID: clientID, Scopes: scopes}
			pc.TokenExpiresAt = nil
			if cachedAccess {
				e := accessExpiry
				pc.AccessTokenExpiresAt = &e
			} else {
				pc.AccessTokenExpiresAt = nil
			}
			r := now.UTC()
			pc.LastRotationAt = &r
		}
		if cfg.CurrentContext == "" {
			cfg.CurrentContext = name
		}
		return nil
	})
	if err != nil {
		undo.rollback(st)
		return err
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Logged in to context %q via Atlassian OAuth (3LO) for %s.\n", name, joinProducts(products))
	fmt.Fprintf(out, "Scopes: %s\n", strings.Join(scopes, " "))
	fmt.Fprintf(out, "The refresh token rotates on every use and lapses after %d days of not using atl (currently %s).\n",
		int(auth.RefreshInactivityWindow.Hours()/24), auth.GrantLapsesAt(now).Format("2006-01-02"))
	fmt.Fprintln(out, "`atl auth status` shows that date; there is no earlier warning to give, because every use moves it.")
	return nil
}

// oauthProducts decides which products this OAuth credential covers.
// Bitbucket is rejected rather than silently dropped: Bitbucket OAuth is a
// different system with its own consumers and endpoints (spec §2.1), and a
// login that quietly ignored it would look like it had set Bitbucket up.
func oauthProducts(f *loginFlags, existing *config.Context) ([]product.Product, error) {
	var ps []product.Product
	switch {
	case len(f.products) > 0:
		parsed, err := parseProducts(f.products)
		if err != nil {
			return nil, err
		}
		ps = parsed
	default:
		for _, p := range productsOf(existing) {
			if p != product.Bitbucket {
				ps = append(ps, p)
			}
		}
		if len(ps) == 0 {
			ps = []product.Product{product.Jira, product.Confluence}
		}
	}
	for _, p := range ps {
		if p == product.Bitbucket {
			//lint:ignore ST1005 message starts with the product's proper noun
			return nil, exitcode.NewError(errors.New("Atlassian OAuth (3LO) does not authenticate against Bitbucket: use a scoped API token for bitbucket, or a Bitbucket OAuth consumer from the workspace settings"))
		}
	}
	return ps, nil
}

func existingClientID(cc *config.Context, ps []product.Product) string {
	if cc == nil {
		return ""
	}
	for _, p := range ps {
		if pc := cc.Products[string(p)]; pc != nil && pc.OAuth != nil && pc.OAuth.ClientID != "" {
			return pc.OAuth.ClientID
		}
	}
	return ""
}

// oauthScopes returns the scopes to request: the flag if given, otherwise
// what the context already used (so --renew asks for no less than before),
// otherwise the per-product defaults.
func oauthScopes(f *loginFlags, cc *config.Context, ps []product.Product) []string {
	if len(f.scopes) > 0 {
		return f.scopes
	}
	var out []string
	if cc != nil {
		for _, p := range ps {
			if pc := cc.Products[string(p)]; pc != nil && pc.OAuth != nil {
				out = appendScopes(out, pc.OAuth.Scopes...)
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, p := range ps {
		out = appendScopes(out, defaultScopes[p]...)
	}
	return out
}

// appendScopes adds vals that are not already in list, preserving order.
// (store.go's appendUnique is the single-value form used for store labels;
// this one is variadic and lives with its only caller.)
func appendScopes(list []string, vals ...string) []string {
	for _, v := range vals {
		found := false
		for _, e := range list {
			if e == v {
				found = true
				break
			}
		}
		if !found {
			list = append(list, v)
		}
	}
	return list
}

// readClientSecret gets the OAuth client secret from stdin, a file or a
// hidden prompt — never from an argument (spec §4.7).
// readClientSecret reads the OAuth client secret from stdin, a file or a
// hidden prompt -- never from argv (spec §4.7) -- and registers it for
// redaction before returning it (final review I-1): it travels in the token
// exchange's body, and that endpoint's error descriptions are echoed back
// into atl's own messages.
func readClientSecret(cmd *cobra.Command, f *loginFlags, tokenURL string) (string, error) {
	secret, err := readClientSecretValue(cmd, f, secretDestination(tokenURL))
	if err != nil {
		return "", err
	}
	if err := registerSuppliedCredential("the OAuth client secret", secret); err != nil {
		return "", err
	}
	return secret, nil
}

// secretDestination is the host of the token endpoint the client secret
// will be sent to, for the prompt to name before the secret is typed
// (final review, closing round: every interactive secret prompt says where
// the secret goes). It degrades to the raw endpoint rather than to nothing:
// an unparsable URL is still more informative than a bare prompt.
func secretDestination(tokenURL string) string {
	u, err := url.Parse(tokenURL)
	if err != nil || u.Host == "" {
		return tokenURL
	}
	return u.Host
}

func readClientSecretValue(cmd *cobra.Command, f *loginFlags, destination string) (string, error) {
	switch {
	case f.clientSecretStdin:
		raw, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return "", exitcode.NewError(fmt.Errorf("reading the client secret from stdin: %w", err))
		}
		secret := strings.TrimRight(string(raw), "\r\n")
		if secret == "" {
			return "", exitcode.NewError(errors.New("--client-secret-stdin was given but stdin was empty"))
		}
		return secret, nil
	case f.clientSecretFile != "":
		raw, err := os.ReadFile(f.clientSecretFile)
		if err != nil {
			return "", exitcode.NewError(fmt.Errorf("reading --client-secret-file: %w", err))
		}
		secret := strings.TrimRight(string(raw), "\r\n")
		if secret == "" {
			return "", exitcode.NewError(fmt.Errorf("--client-secret-file %s is empty", f.clientSecretFile))
		}
		return secret, nil
	case stdinIsTerminal():
		secret, err := readSecret(cmd, "OAuth client secret", destination)
		if err != nil {
			return "", err
		}
		if secret == "" {
			return "", exitcode.NewCancel(errors.New("no client secret entered"))
		}
		return secret, nil
	}
	return "", exitcode.NewError(errors.New("no terminal to prompt on: pass the client secret with --client-secret-stdin or --client-secret-file (atl never accepts a secret as an argument)"))
}

// authorizeInBrowser runs the consent step and returns the authorization
// code. The redirect comes back to a loopback listener this process owns,
// which is the only part of the flow that does not need the user to paste
// anything.
//
// buildAuthURL turns the CSRF state this function generates into the full
// consent-screen URL. It is a callback rather than clientID/scopes
// parameters because the two OAuth systems atl speaks build that URL
// differently — auth.AuthorizeURL adds an "audience" parameter that is an
// Atlassian 3LO concept Bitbucket's authorize endpoint does not document
// (auth.BuildBitbucketAuthorizeURL, oauth_bitbucket.go) — while everything
// else in this function (the loopback listener, the redirect handling, the
// state check) is identical for both and lives here exactly once.
func authorizeInBrowser(cmd *cobra.Command, redirectURI string, noBrowser bool, buildAuthURL func(state string) string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" {
		return "", exitcode.NewError(fmt.Errorf("--redirect-uri %q must be an http URL on localhost, registered identically wherever the consumer/app was registered", redirectURI))
	}
	// Loopback only, and only the two forms this function then listens on.
	// This is the single thing keeping the authorisation code on this
	// machine: a --redirect-uri pointing anywhere else would have Atlassian
	// deliver the code straight to that host. "::1" is refused too — the
	// listener below binds 127.0.0.1, so accepting it produced a login that
	// waited out the whole timeout for a callback that could not arrive
	// (review round 1, I-1 and minor).
	if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" {
		return "", exitcode.NewError(fmt.Errorf("--redirect-uri %q must point at localhost or 127.0.0.1: atl listens on that address itself", redirectURI))
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return "", exitcode.NewError(fmt.Errorf("listening on %s for the OAuth redirect: %w (another atl login may still be running)", redirectURI, err))
	}
	defer ln.Close()

	state, err := randomState()
	if err != nil {
		return "", exitcode.NewError(err)
	}
	authURL := buildAuthURL(state)

	errOut := cmd.ErrOrStderr()
	fmt.Fprintf(errOut, "Open this URL to authorise atl:\n\n  %s\n\n", authURL)
	fmt.Fprintf(errOut, "Waiting for the redirect to %s (Ctrl-C to abort).\n", redirectURI)
	if !noBrowser {
		if err := browserOpener(authURL); err != nil {
			fmt.Fprintf(errOut, "atl: could not open a browser (%v); open the URL above yourself.\n", err)
		}
	}

	return awaitAuthorizationCode(cmd, ln, u.Path, state)
}

// awaitAuthorizationCode serves the single redirect request and returns
// the code it carries. A denied consent screen and a Ctrl-C are both the
// user saying no, which is exit 2 (spec §3.4).
func awaitAuthorizationCode(cmd *cobra.Command, ln net.Listener, path, state string) (string, error) {
	type result struct {
		code string
		err  error
	}
	results := make(chan result, 1)
	// Only the first answer is kept. A second callback — a reload, a
	// double redirect — must not block its handler forever on a channel
	// nobody reads again, which is what a bare send on a buffered-by-one
	// channel would do (review round 1, minor).
	send := func(r result) {
		select {
		case results <- r:
		default:
		}
	}

	srv := &http.Server{
		// ReadHeaderTimeout guards the loopback callback listener against a
		// client that opens the connection and then trickles headers in
		// forever (Slowloris, CWE-400/gosec G112). The listener is
		// loopback-only and short-lived, but the timeout costs nothing and
		// closes the one open question a security-focused CLI should not
		// leave unanswered.
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if path != "" && r.URL.Path != path {
				http.NotFound(w, r)
				return
			}
			q := r.URL.Query()
			// The state is checked first, before the error branch: without
			// that, any local page could abort someone's login with a bare
			// GET /callback?error=x. Fail-closed either way, but a stranger
			// should not be able to cancel it at all.
			if q.Get("state") != state {
				// The same check is what stops a code from somewhere else
				// being exchanged and stored as this user's credential.
				reply(w, "This redirect did not match the request atl made. Nothing was stored.")
				send(result{err: exitcode.NewError(errors.New("the OAuth redirect carried the wrong state parameter and was ignored"))})
				return
			}
			switch {
			case q.Get("error") != "":
				reply(w, "Authorisation was declined. You can close this tab and return to the terminal.")
				send(result{err: exitcode.NewCancel(fmt.Errorf("the authorisation was declined (%s)", transport.Redact(q.Get("error"))))})
			case q.Get("code") == "":
				reply(w, "This redirect carried no authorisation code.")
				send(result{err: exitcode.NewError(errors.New("the OAuth redirect carried no authorisation code"))})
			default:
				reply(w, "atl is authorised. You can close this tab and return to the terminal.")
				send(result{code: q.Get("code")})
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	select {
	case res := <-results:
		return res.code, res.err
	case <-cmd.Context().Done():
		return "", exitcode.NewCancel(errors.New("the browser flow was aborted"))
	case <-time.After(browserFlowTimeout):
		return "", exitcode.NewCancel(fmt.Errorf("no OAuth redirect arrived within %s", browserFlowTimeout))
	}
}

func reply(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, msg)
}

func randomState() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating the OAuth state parameter: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// runBitbucketOAuthLogin performs the Bitbucket OAuth authorization-code
// flow and writes down everything it learns, mirroring runOAuthLogin
// above. Bitbucket OAuth is a separate system from Atlassian 3LO (spec
// §2.1): the consumer is registered in a Bitbucket workspace's own
// OAuth-consumer settings, not the Atlassian Developer Console, and it has
// its own token/authorize endpoints (internal/auth/oauth_bitbucket.go).
//
// There is no offline_access-equivalent scope to add: verified against
// support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/,
// Bitbucket issues a refresh token on every authorization_code and
// refresh_token grant response by default, with no scope required to ask
// for one.
func runBitbucketOAuthLogin(cmd *cobra.Command, f *loginFlags) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}
	name, existing, err := loginContext(cmd, cfg, f)
	if err != nil {
		return err
	}
	sel, err := storeSelection(cmd, contextStoreMode(existing))
	if err != nil {
		return exitcode.NewError(err)
	}

	workspace := firstNonEmpty(f.workspace, contextWorkspace(existing))
	if workspace == "" && stdinIsTerminal() {
		workspace, err = promptFor(cmd, "Bitbucket workspace (e.g. acme), empty to configure it later: ")
		if err != nil {
			return err
		}
	}

	clientID := firstNonEmpty(f.clientID, existingBitbucketClientID(existing))
	if clientID == "" && stdinIsTerminal() {
		clientID, err = promptFor(cmd, "Bitbucket OAuth consumer key (from the workspace's OAuth consumer settings): ")
		if err != nil {
			return err
		}
	}
	if clientID == "" {
		//lint:ignore ST1005 message starts with the product's proper noun
		return exitcode.NewError(errors.New("Bitbucket OAuth is bring-your-own-app: pass --client-id (the consumer's key, from the workspace's own OAuth consumer settings — not the Atlassian Developer Console)"))
	}

	scopes := f.scopes
	if len(scopes) == 0 {
		scopes = existingBitbucketScopes(existing)
	}
	redirectURI := f.redirectURI
	if redirectURI == "" {
		redirectURI = defaultRedirectURI
	}

	// Open the store before asking for anything, for the same reason both
	// other login paths do: a machine without a usable keyring must fail
	// with the two documented ways out (spec §4.4), not after the user has
	// clicked through a browser flow.
	st, err := openStore(sel)
	if err != nil {
		return exitcode.NewError(err)
	}

	secret, err := readClientSecret(cmd, f, bitbucketOAuthTokenURL)
	if err != nil {
		return err
	}

	code, err := authorizeInBrowser(cmd, redirectURI, f.noBrowser, func(state string) string {
		return auth.BuildBitbucketAuthorizeURL(bitbucketOAuthAuthorizeURL, clientID, scopes, redirectURI, state)
	})
	if err != nil {
		return err
	}

	// Bitbucket's exchange authenticates with HTTP Basic auth, which the
	// transport-level RoundTripper (internal/transport) checks against an
	// allowlist for every request carrying an Authorization header. What
	// makes that check pass here is that allow, below, is a concrete
	// transport.Allowlist{} value, not a nil HostChecker — transport.New
	// treats a *nil* Allowlist field as deny-all (denyAllHosts,
	// transport/client.go), whereas a zero-value transport.Allowlist{}
	// still allows every fixedHosts entry, bitbucket.org included, however
	// its own SiteHost field is left (fix round 2, N-4: an earlier version
	// of this comment conflated "transport.Options{} left empty" with "a
	// nil HostChecker", which happen to coincide for Options{}'s own
	// zero-valued Allowlist field but are not the same claim — the
	// distinction is exactly what makes the concrete value below correct
	// and a bare transport.Options{} wrong). Matches the same fallback in
	// newBitbucketOAuth, oauth.go.
	allow := bitbucketOAuthTokenHosts
	if allow == nil {
		allow = transport.Allowlist{}
	}
	client := transport.New(transport.Options{Allowlist: allow})
	res, err := auth.ExchangeBitbucketAuthorizationCode(cmd.Context(), client, bitbucketOAuthTokenURL, allow, clientID, secret, code, redirectURI)
	if err != nil {
		return err
	}
	if res.RefreshToken == "" {
		// Bitbucket documents a refresh token on every authorization_code
		// exchange; failing here, browser still open, is the kinder answer
		// to the rare case it did not arrive (mirrors runOAuthLogin's
		// offline_access check above).
		return exitcode.NewError(errors.New("the token endpoint returned no refresh token, though Bitbucket normally issues one on every authorization_code exchange"))
	}

	now := timeNow()
	accessExpiry := now.Add(time.Duration(res.ExpiresIn) * time.Second).UTC()

	fingerprint := store.Fingerprint(clientID)
	var undo storeUndo
	cachedAccess := true
	if err := undo.set(st, store.OAuthKey(name, fingerprint, store.KindRefresh), res.RefreshToken); err != nil {
		undo.rollback(st)
		return exitcode.NewError(fmt.Errorf("storing the refresh token: %w", err))
	}
	if err := undo.set(st, store.OAuthKey(name, fingerprint, store.KindClientSecret), secret); err != nil {
		undo.rollback(st)
		return exitcode.NewError(fmt.Errorf("storing the OAuth client secret: %w", err))
	}
	// The site this grant belongs to, recorded next to it (C-1). A
	// Bitbucket login never sets a site of its own — the grant is scoped to
	// a workspace, not to an Atlassian site — so what is bound is whatever
	// the context already had, most often nothing at all.
	if err := recordSiteBinding(&undo, st, store.OAuthKey(name, fingerprint, store.KindSiteBinding), contextSite(existing)); err != nil {
		undo.rollback(st)
		return exitcode.NewError(fmt.Errorf("recording the site the Bitbucket grant belongs to: %w", err))
	}
	// V-1 (spec §9): same degrade-to-memory-only fallback as the Atlassian
	// path — a failure here is reported and the login still succeeds.
	if err := undo.set(st, store.OAuthKey(name, fingerprint, store.KindAccess), res.AccessToken); err != nil {
		cachedAccess = false
		fmt.Fprintf(cmd.ErrOrStderr(), "atl: the access token could not be cached (%v); every invocation will refresh instead\n", err)
	}

	err = withConfig(func(cfg *config.File, _ string) error {
		cc := cfg.Contexts[name]
		if cc == nil {
			cc = &config.Context{}
			cfg.Contexts[name] = cc
		}
		cc.Store = sel.Mode
		if workspace != "" {
			cc.BitbucketWorkspace = workspace
		}
		if cc.Products == nil {
			cc.Products = map[string]*config.Product{}
		}
		pc := cc.Products[string(product.Bitbucket)]
		if pc == nil {
			pc = &config.Product{}
			cc.Products[string(product.Bitbucket)] = pc
		}
		pc.CredentialKind = kindBitbucketOAuth
		// Bitbucket has a single base URL whatever the credential kind
		// (spec §2.2), so token_base does not apply here any more than it
		// does to the Atlassian 3LO arm above.
		pc.TokenBase = ""
		pc.OAuth = &config.OAuthSpec{ClientID: clientID, Scopes: scopes}
		pc.TokenExpiresAt = nil
		if cachedAccess {
			e := accessExpiry
			pc.AccessTokenExpiresAt = &e
		} else {
			pc.AccessTokenExpiresAt = nil
		}
		r := now.UTC()
		pc.LastRotationAt = &r
		if cfg.CurrentContext == "" {
			cfg.CurrentContext = name
		}
		return nil
	})
	if err != nil {
		undo.rollback(st)
		return err
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Logged in to context %q via Bitbucket OAuth.\n", name)
	if workspace != "" {
		fmt.Fprintf(out, "Bitbucket workspace: %s\n", workspace)
	} else {
		// Both halves of this line were commands that cannot work (fix
		// round 4, R3-2's own sweep for further sites of the class):
		//
		//   - `atl login --renew` without --product bitbucket: this line
		//     is printed on a context that may also serve Jira over
		//     Atlassian 3LO (spec line 424), and a bare --renew on such a
		//     context takes runLogin's Atlassian case, which never writes
		//     BitbucketWorkspace — so --bitbucket-workspace would be read
		//     by nobody and the workspace would still be missing.
		//   - `atl context set …`: there is no such subcommand at all.
		//     `atl context` has list/use/show/create/delete/rename/
		//     refresh-cloudid (context.go); the writable config keys live
		//     under `atl config set contexts.<name>.bitbucket_workspace`
		//     (config.go's contextFields).
		//
		// TestBitbucketOAuthLoginWithoutWorkspacePrintsCommandsThatWork
		// extracts both printed commands and *runs* the config one
		// instead of matching its text. The renew one is not run there —
		// it would need a second browser flow — so that half is checked
		// for the flags that make it select this provider, and the fact
		// that those flags reach runBitbucketOAuthLogin on a mixed
		// context is pinned separately by
		// TestLoginRenewProductBitbucketOnAMixedContextTakesBitbucketOAuthRoute.
		fmt.Fprintf(out, "No Bitbucket workspace recorded; `atl bitbucket` commands need one — set it with `atl login --renew --context %s --product bitbucket --bitbucket-workspace <workspace>` or `%s`.\n", name, setWorkspaceCommand(name, "<workspace>"))
	}
	fmt.Fprintln(out, "The access token expires in two hours and refreshes automatically in the background; unlike Atlassian 3LO there is no separate expiry warning for it (spec §3.5).")
	return nil
}

// existingBitbucketClientID mirrors existingClientID for the single
// Bitbucket product, so --renew and a prompt fallback both find a
// previously registered consumer key without the caller repeating it.
func existingBitbucketClientID(cc *config.Context) string {
	if cc == nil {
		return ""
	}
	if pc := cc.Products[string(product.Bitbucket)]; pc != nil && pc.OAuth != nil {
		return pc.OAuth.ClientID
	}
	return ""
}

// existingBitbucketScopes mirrors oauthScopes' "otherwise what the context
// already used" half for the single Bitbucket product, so --renew asks for
// no less than before when --scope is not repeated.
func existingBitbucketScopes(cc *config.Context) []string {
	if cc == nil {
		return nil
	}
	if pc := cc.Products[string(product.Bitbucket)]; pc != nil && pc.OAuth != nil {
		return pc.OAuth.Scopes
	}
	return nil
}

// openBrowser is a best-effort launcher. It deliberately adds no
// dependency: the URL is always printed as well, so a failure here costs a
// copy-paste rather than the login.
func openBrowser(rawURL string) error {
	// rawURL is the OAuth authorize URL atl itself just built (buildAuthURL
	// in authorizeInBrowser) for the browser to open, passed as a single
	// argv element to a fixed, hardcoded OS opener -- never through a
	// shell, so there is no injection vector even though the URL's query
	// string embeds user-supplied --client-id/--redirect-uri values. This
	// is the same launch pattern gh, gcloud and every browser-based OAuth
	// CLI uses.
	cmd := browserCommand(rawURL)
	// The child's output would land in the middle of atl's own; discard it.
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Start()
}

// browserCommand builds the launcher, separated from starting it so a test
// can inspect the environment the browser would inherit (final review M-1).
func browserCommand(rawURL string) *exec.Cmd {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL) // #nosec G204 -- fixed opener binary, URL is atl's own generated authorize URL, no shell involved
	case "darwin":
		cmd = exec.Command("open", rawURL) // #nosec G204 -- fixed opener binary, URL is atl's own generated authorize URL, no shell involved
	default:
		cmd = exec.Command("xdg-open", rawURL) // #nosec G204 -- fixed opener binary, URL is atl's own generated authorize URL, no shell involved
	}
	// It inherits a sanitized environment, like every other child atl
	// starts (final review M-1): a browser is a long-lived process, often
	// already running as the user's whole session, and there is no reason
	// for it to receive ATL_TOKEN or ATL_STORE_PASSPHRASE.
	cmd.Env = secretenv.Sanitized()
	return cmd
}
