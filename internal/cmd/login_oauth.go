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
	"github.com/ufelmann/atlassian-cli/internal/auth"
	"github.com/ufelmann/atlassian-cli/internal/auth/store"
	"github.com/ufelmann/atlassian-cli/internal/config"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/product"
	"github.com/ufelmann/atlassian-cli/internal/transport"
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

	secret, err := readClientSecret(cmd, f)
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

	code, err := authorizeInBrowser(cmd, clientID, scopes, redirectURI, f.noBrowser)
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
func readClientSecret(cmd *cobra.Command, f *loginFlags) (string, error) {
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
		secret, err := readSecret(cmd, "OAuth client secret: ")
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
func authorizeInBrowser(cmd *cobra.Command, clientID string, scopes []string, redirectURI string, noBrowser bool) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" {
		return "", exitcode.NewError(fmt.Errorf("--redirect-uri %q must be an http URL on localhost, registered identically in the Developer Console", redirectURI))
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
	authURL := auth.AuthorizeURL(oauthAuthorizeURL, clientID, scopes, redirectURI, state)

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

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	})}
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

// openBrowser is a best-effort launcher. It deliberately adds no
// dependency: the URL is always printed as well, so a failure here costs a
// copy-paste rather than the login.
func openBrowser(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	// The child's output would land in the middle of atl's own; discard it.
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Start()
}
