package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// apiTarget is everything a command needs to reach one product in one
// context: where to send the request, how to sign it, and which hosts the
// answer may point at.
type apiTarget struct {
	ContextName string
	Site        string
	BaseURL     string
	Client      *http.Client
	Auth        auth.Authenticator
	Allowlist   transport.HostChecker

	// BitbucketWorkspace is the context's configured workspace (spec §4.2).
	// The convenience commands under `atl bitbucket` need it to build a
	// path (/2.0/repositories/{workspace}) and have no --workspace flag of
	// their own (spec §3.1's flag table lists none), so it is threaded
	// through the target instead.
	BitbucketWorkspace string

	// LoginCommand is the login that re-authenticates this context and
	// product, spelled from what the context records (loginCommandFor).
	// It is carried on the target because the layer that reports a
	// rejected credential -- internal/api's normaliser -- knows neither
	// the context nor the provider, and a hint that guesses either is
	// advice that cannot work (final review X-5).
	LoginCommand string
}

// targetResolver is the seam that lets a test drive a command against an
// httptest server without a config file, a keyring or a network.
type targetResolver func(cmd *cobra.Command, p product.Product) (*apiTarget, error)

// resolveTarget binds a product to the current context (spec §4.2). The
// precedence is --context > ATL_CONTEXT > current-context, and it is the
// same regardless of which of the three the name came from.
//
// What is read here is written by `atl login` and the `atl context`
// family (internal/cmd/auth.go, context.go).
func resolveTarget(cmd *cobra.Command, p product.Product) (*apiTarget, error) {
	path, err := config.Path()
	if err != nil {
		return nil, exitcode.NewError(fmt.Errorf("locating the config file: %w", err))
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, exitcode.NewError(err)
	}

	name := contextName(cmd, cfg)
	if name == "" {
		return nil, exitcode.NewAuth(fmt.Errorf("no context is configured yet: run atl login"))
	}
	ctx, ok := cfg.Contexts[name]
	if !ok || ctx == nil {
		return nil, exitcode.NewError(fmt.Errorf("unknown context %q in %s: run atl context list", name, path))
	}

	// ATL_SITE is optional, but a contradiction is exit 1 rather than a
	// silent choice between two sites — that is the wrong-instance accident
	// §4.2 exists to prevent. The rule is the same whichever way the
	// context was resolved (--context, ATL_CONTEXT or the file): the
	// earlier draft's "--context plus ATL_TOKEN" special case was
	// bypassable through the env var and is gone.
	if envSite := os.Getenv("ATL_SITE"); envSite != "" && envSite != ctx.Site {
		if ctx.Site == "" {
			return nil, exitcode.NewError(fmt.Errorf("ATL_SITE is %q but context %q has no site: a credential binds to the resolved context and its site", envSite, name))
		}
		return nil, exitcode.NewError(fmt.Errorf("ATL_SITE is %q but context %q uses site %q: refusing to guess which one you meant", envSite, name, ctx.Site))
	}

	// The self-reported expiry warning from §3.5 rides on every command
	// that actually uses the credential, not just on `atl auth status`.
	// It goes to stderr so a script's stdout stays parseable, and it is
	// silent unless a validity was recorded at login: no invented dates.
	warnTokenExpiry(errStream(cmd), name, p, productConfig(ctx, p), timeNow())
	// The day-60 3LO hint (§3.5). It is computed before the authenticator
	// runs, because this invocation is about to refresh the token and reset
	// the very window being reported on.
	warnGrantAge(errStream(cmd), name, p, productConfig(ctx, p), timeNow())

	client := transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: ctx.Site}})

	authenticator, err := authenticatorFor(cmd, name, ctx, p)
	if err != nil {
		return nil, err
	}

	kind, err := baseKind(cmd.Context(), client, name, ctx, p, authenticator)
	if err != nil {
		return nil, err
	}
	base, err := product.BaseURL(p, kind, ctx.Site, ctx.CloudID)
	if err != nil {
		return nil, exitcode.NewError(err)
	}

	return &apiTarget{
		ContextName:        name,
		Site:               ctx.Site,
		BaseURL:            base,
		Client:             client,
		Auth:               authenticator,
		Allowlist:          transport.Allowlist{SiteHost: ctx.Site},
		BitbucketWorkspace: ctx.BitbucketWorkspace,
		LoginCommand:       loginCommandFor(name, ctx, p),
	}, nil
}

func contextName(cmd *cobra.Command, cfg *config.File) string {
	if cmd != nil {
		if flag, err := cmd.Flags().GetString("context"); err == nil && flag != "" {
			return flag
		}
	}
	if env := os.Getenv("ATL_CONTEXT"); env != "" {
		return env
	}
	return cfg.CurrentContext
}

// Credential kinds as they appear in the config file. These name the
// authentication *mechanism* only; which host the credential is valid
// against is the separate token_base axis (spec §4.2, config.Product).
//
// "exec" is deliberately not a fourth value here. An earlier draft of the
// spec listed it as one, which self-contradicted §4.3's very next
// sentence: the auth scheme is derived from credential_kind, and "exec"
// does not answer Basic-or-Bearer. credential_exec is a *source*, layered
// on top of one of the three kinds below — see authenticatorFor.
// They alias internal/auth's exported set rather than repeating the
// strings: auth.Probe compares an Authenticator's own Kind() against
// auth.KindAPIToken, so a spelling that drifted apart here would silently
// stop the probe running for API tokens with nothing failing to compile
// (final review X-6).
const (
	kindAPIToken       = auth.KindAPIToken
	kindAtlassianOAuth = auth.KindAtlassianOAuth
	kindBitbucketOAuth = auth.KindBitbucketOAuth
)

// Values of products.*.token_base.
const (
	tokenBaseSite    = "site"
	tokenBaseGateway = "gateway"
)

// productConfig returns the per-product section, never nil. A context may
// serve Jira over 3LO and Bitbucket over an API token (spec §4.2), so every
// one of these decisions is per product, never per context.
func productConfig(ctx *config.Context, p product.Product) *config.Product {
	if ctx.Products != nil {
		if pc, ok := ctx.Products[string(p)]; ok && pc != nil {
			return pc
		}
	}
	return &config.Product{}
}

// probeCredentialKind is auth.Probe, indirected so a test can substitute it.
// It is the fallback when token_base is missing, i.e. when nothing recorded
// the probe's answer at login time.
var probeCredentialKind = auth.Probe

// baseKind decides which base URL the credential is valid against and
// returns the product.CredentialKind that encodes it.
//
// This used to be folded into credential_kind and fall back to "a site is
// configured, so it must be a classic token". That is wrong for the normal
// scoped-token context, which records a site *and* a cloud id: it resolved
// to https://{site} and sent every request to a base the token does not
// authenticate against (review N-1). The axes are now separate — the
// mechanism is credential_kind, the host is token_base — and when
// token_base is missing the probe answers the question rather than the
// presence of a site being read as an answer.
//
// The atlassian-oauth arm below arrives with Task 9, in the same commit
// that teaches authenticatorFor to build that authenticator — before it,
// the arm was unreachable in every build that could get here, dead code
// that looked like coverage. bitbucket-oauth needs no arm of its own here:
// it falls into the same "Bitbucket has a single base" branch below as
// every other Bitbucket credential kind, because — unlike the Atlassian
// gateway split — Bitbucket OAuth's base is api.bitbucket.org exactly like
// a Bitbucket API token's (spec §2.2's base-URL table). authenticatorFor
// builds the bitbucket-oauth authenticator itself (Task 12,
// newBitbucketOAuth in oauth.go).
func baseKind(ctx context.Context, client *http.Client, name string, cc *config.Context, p product.Product, a auth.Authenticator) (product.CredentialKind, error) {
	pc := productConfig(cc, p)

	// A 3LO bearer token is only ever valid against the gateway (spec
	// §2.2), so there is nothing to probe and token_base does not apply.
	if pc.CredentialKind == kindAtlassianOAuth {
		return product.KindAtlassianOAuth, nil
	}

	// Bitbucket has a single base whatever the token is (product.BaseURL),
	// so there is nothing to decide and nothing to probe.
	if p == product.Bitbucket {
		return product.KindClassicToken, nil
	}

	switch pc.TokenBase {
	case tokenBaseSite:
		return product.KindClassicToken, nil
	case tokenBaseGateway:
		return product.KindScopedToken, nil
	case "":
	default:
		return "", exitcode.NewError(fmt.Errorf("context %q: unknown token_base %q for %s: expected %q or %q", name, pc.TokenBase, p, tokenBaseSite, tokenBaseGateway))
	}

	// No recorded answer: ask the server rather than guess. atl login
	// records the result, so this costs one request only on a config that
	// predates it or was hand-written.
	kind, err := probeCredentialKind(ctx, client, p, cc.Site, cc.CloudID, a)
	if err != nil {
		return "", err
	}
	return kind, nil
}

// authenticatorFor builds the Authorization applier. An environment token
// binds to the resolved context and its site only (spec §4.2); it is read
// before the store so CI does not need a keyring.
//
// credential_kind decides the scheme (Basic for api-token, Bearer for the
// OAuth kinds) exactly as before; credential_exec, when set on the
// context, only changes *where the token comes from* for whichever kind is
// configured — the command's stdout instead of the keyring or a stored
// refresh token (spec §4.3). That is one axis (scheme, from
// credential_kind) crossed with one override (source, from
// credential_exec), not a fourth credential_kind value: an earlier spec
// draft had "exec" as a literal credential_kind, which contradicted its
// own scheme-derivation rule ("exec" answers neither Basic nor Bearer) and
// was corrected after review.
func authenticatorFor(cmd *cobra.Command, name string, ctx *config.Context, p product.Product) (auth.Authenticator, error) {
	return authenticatorWithBinding(cmd, name, ctx, p, bindingRequired)
}

// authenticatorForRebind is authenticatorFor for `atl context set-site`:
// the credential is read in order to be re-verified against, and re-bound
// to, the host named on that command line, so the binding it currently
// carries is the thing being changed rather than a precondition. Without
// this the command could not repair the very mismatch binding.go's refusal
// advises it for — the credential's binding names the old host, and
// enforcing it would refuse the repair (final review, closing round).
func authenticatorForRebind(cmd *cobra.Command, name string, ctx *config.Context, p product.Product) (auth.Authenticator, error) {
	return authenticatorWithBinding(cmd, name, ctx, p, bindingRebinding)
}

func authenticatorWithBinding(cmd *cobra.Command, name string, ctx *config.Context, p product.Product, policy siteBindingPolicy) (auth.Authenticator, error) {
	// The site binding (final review C-1). The three store-backed paths
	// enforce it where they read the credential — tokenFromStore below,
	// newAtlassianOAuth and newBitbucketOAuth — and require a recorded
	// binding to exist. The two sources that never touch the store have
	// nowhere to record one, so they are checked here against whatever an
	// earlier login left behind, and only when there is something to check
	// against (checkRecordedSiteBinding).
	envTok, err := envToken(p)
	if err != nil {
		return nil, err
	}
	if ctx.CredentialExec != nil || envTok != "" {
		if err := checkRecordedSiteBinding(cmd, name, ctx, p, recordedPolicy(policy)); err != nil {
			return nil, err
		}
	}

	switch kind := productConfig(ctx, p).CredentialKind; kind {
	case "", kindAPIToken:
		// Checked here, before the credential_exec branch, not only below:
		// an exec-sourced api-token credential needs the email exactly as
		// much as a store-backed one does (it is still Basic auth), and
		// this arm used to return before the store-backed path's check
		// ever ran, so a context with credential_exec but no email sent
		// Basic base64(":token") — a request that fails opaquely at the
		// server instead of atl saying what is missing.
		if ctx.Email == "" {
			return nil, exitcode.NewAuth(fmt.Errorf("context %q has no email, which an API token needs as its Basic-auth user: run `%s`", name, enrolCommand(name, ctx, p)))
		}
		if ctx.CredentialExec != nil {
			return newExecAuthenticator(cmd, ctx.CredentialExec, auth.ExecBasic, kindAPIToken, ctx.Email)
		}
		// Falls through to the store-backed API-token path below.
	case kindAtlassianOAuth:
		if ctx.CredentialExec != nil {
			// An exec-sourced OAuth credential is a bare access token, not
			// a refresh grant: there is nothing to rotate and nothing to
			// refresh, so this bypasses newAtlassianOAuth (and with it the
			// §4.4 store and the §4.6 cross-process lock) entirely, the
			// same way the api-token arm above does. Caching stays
			// process-local, inside auth.NewExec itself — see
			// TestAuthenticatorFor_OAuthWithCredentialExec_UsesBearer_NoTokenEndpointCalls.
			return newExecAuthenticator(cmd, ctx.CredentialExec, auth.ExecBearer, kindAtlassianOAuth, "")
		}
		// The OAuth path deliberately ignores ATL_TOKEN and
		// ATL_{PRODUCT}_TOKEN: those carry an API token, which is applied
		// as Basic auth with the account email, and silently sending one
		// as a bearer token (or the OAuth token as Basic) would be a
		// credential mix-up presented as a login. A context that wants an
		// environment token is an api-token context.
		return newAtlassianOAuth(cmd, name, ctx, p, policy)
	case kindBitbucketOAuth:
		if ctx.CredentialExec != nil {
			// Same reasoning as the Atlassian arm above: an exec-sourced
			// credential is a bare access token, not a refresh grant, so
			// this bypasses newBitbucketOAuth (and with it the §4.4 store
			// and the §4.6 cross-process lock) entirely.
			return newExecAuthenticator(cmd, ctx.CredentialExec, auth.ExecBearer, kindBitbucketOAuth, "")
		}
		return newBitbucketOAuth(cmd, name, ctx, p, policy)
	case "exec":
		// "exec" is not a kind, and this is now the only place that can
		// say so: `atl config set` no longer writes credential_kind at all
		// (config.go's refuseSecurityKey), so the value can only arrive by
		// hand — which spec §4.2 treats as normal — and the guidance has to
		// live where a hand-written config is read rather than where it
		// used to be typed.
		return nil, exitcode.NewError(fmt.Errorf("context %q: credential_kind %q for %s is not valid: exec is a token source, not a kind — set credential_kind to %s or %s as usual, and configure credential_exec on the context to source its token from a command instead of the store", name, kind, p, kindAPIToken, kindAtlassianOAuth))
	default:
		return nil, exitcode.NewError(fmt.Errorf("context %q: unknown credential_kind %q for %s: expected %q, %q or %q", name, kind, p, kindAPIToken, kindAtlassianOAuth, kindBitbucketOAuth))
	}

	token := envTok
	if token == "" {
		var err error
		token, err = tokenFromStore(cmd, name, ctx, p, policy)
		if err != nil {
			return nil, err
		}
	}
	return auth.NewAPIToken(ctx.Email, token), nil
}

// newExecAuthenticator builds the credential_exec-sourced authenticator for
// one product of one context (spec §4.3): the command's stdout stands in
// for the store, wrapped in whichever scheme the caller already decided
// from credential_kind. It is the only path that never touches the store
// or the §4.6 lock: the token is sourced fresh from the configured command
// on first use and kept process-local only (auth.NewExec's own caching).
//
// kind is passed through as the authenticator's own Kind() (spec §4.3):
// auth.Probe dispatches on it, and it must read as "api-token" for an
// exec-sourced api-token context to reach the probe at all, exactly like a
// store-backed one — see auth.execAuthenticator.Kind's doc comment.
func newExecAuthenticator(cmd *cobra.Command, spec *config.ExecSpec, scheme auth.ExecScheme, kind, email string) (auth.Authenticator, error) {
	path, err := config.Path()
	if err != nil {
		return nil, exitcode.NewError(fmt.Errorf("locating the config file: %w", err))
	}
	return auth.NewExec(auth.ExecConfig{
		Command: spec.Command,
		Args:    spec.Args,
		Env:     spec.Env,
		Timeout: spec.Timeout,
	}, scheme, kind, email, path, errStream(cmd)), nil
}

// errStream is cmd.ErrOrStderr() that tolerates a nil command, so a
// caller constructing a target outside cobra (a test) does not have to
// build one just to receive a warning.
func errStream(cmd *cobra.Command) io.Writer {
	if cmd == nil {
		return os.Stderr
	}
	return cmd.ErrOrStderr()
}

func tokenFromStore(cmd *cobra.Command, name string, cc *config.Context, p product.Product, policy siteBindingPolicy) (string, error) {
	// The store is the one the context records (spec §4.2), which is what
	// makes `atl login --store file` a one-off decision rather than an
	// ATL_STORE every later command has to carry.
	st, err := openStoreFor(cmd, cc)
	if err != nil {
		return "", exitcode.NewError(err)
	}
	// "Absent" and "unreadable" are kept apart here for the same reason
	// atlassianOAuth.mustGet and bitbucketOAuth.mustGet keep them apart
	// (final review X-3, and see their doc comments): this used to drop err
	// entirely and report every store failure as "no credential stored: run
	// atl login". A locked or broken keyring therefore told an API-token
	// user to log in again — the one action that overwrites a credential
	// that was merely unreadable — and it did so at exit 4, contradicting
	// `atl auth status`, which reports the same store as unreadable rather
	// than empty. Only an answer from a store that worked can justify
	// exitcode.Auth.
	token, err := st.Get(store.Key(name, string(p), store.KindRefresh))
	switch {
	case err == nil && token != "":
	case err == nil:
		return "", exitcode.NewAuth(fmt.Errorf("the stored %s credential for context %q is empty: run `%s`", p, name, loginCommandFor(name, cc, p)))
	case errors.Is(err, store.ErrNotFound):
		return "", exitcode.NewAuth(fmt.Errorf("no %s credential stored for context %q: run `%s`", p, name, loginCommandFor(name, cc, p)))
	default:
		return "", exitcode.NewError(fmt.Errorf("reading the stored %s credential for context %q: %w (this is a store failure, not a missing credential — do not assume you are logged out)", p, name, err))
	}
	// Registered the moment it leaves the store (spec §4.5, final review
	// I-1): everything downstream -- error messages, the exec command's
	// stderr, `atl api -i` -- can only mask a secret Redact already knows.
	transport.RegisterSecret(token)
	// Checked after the credential is found and before it is handed out:
	// the binding is what stops a rewritten `site` from turning this token
	// into a request to a host of someone else's choosing (C-1).
	if err := verifySiteBinding(st, name, cc, p, policy); err != nil {
		return "", err
	}
	return token, nil
}

// envToken reads the credential a CI runner passes in the environment
// (spec §4.2, §4.7). ATL_{PRODUCT}_TOKEN is the specific answer and beats
// the catch-all ATL_TOKEN.
func envToken(p product.Product) (string, error) {
	name := "ATL_" + strings.ToUpper(string(p)) + "_TOKEN"
	t := os.Getenv(name)
	if t == "" {
		name, t = "ATL_TOKEN", os.Getenv("ATL_TOKEN")
	}
	if t == "" {
		return "", nil
	}
	// Refused rather than used, for the same reason credential_exec refuses
	// one (final review I-3, auth.validateToken): a credential atl cannot
	// mask in its own output is a credential it cannot keep, and nothing a
	// real Atlassian token looks like is anywhere near this short.
	if !transport.Maskable(t) {
		return "", exitcode.NewError(fmt.Errorf("%s holds a %d-character credential, and atl refuses one shorter than %d characters: it could not mask a value that short in its own output (spec §4.5) without corrupting unrelated text", name, len(t), transport.MinSecretLen))
	}
	// An environment token is as much a credential as a stored one, and
	// nothing registered it before (final review I-1).
	transport.RegisterSecret(t)
	return t, nil
}
