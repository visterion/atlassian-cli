package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/render"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// Revocation URLs. atl logout deletes local credentials; it deliberately
// does not revoke anything at Atlassian or Bitbucket, because that is only
// possible in those web UIs — so the message says so and names them (spec
// §4.4b).
const (
	apiTokenRevokeURL  = "https://id.atlassian.com/manage-profile/security/api-tokens" // #nosec G101 -- public revocation URL, not a credential
	grantRevokeURL     = "https://id.atlassian.com/manage-profile/apps"                // #nosec G101 -- public revocation URL, not a credential
	bitbucketRevokeURL = "https://bitbucket.org/account/settings/app-authorizations/"  // #nosec G101 -- public revocation URL, not a credential
)

// These four are the help texts of the flags `atl login` and
// `atl context create` share: they write the same config fields, and a flag
// that reads as two different things on two commands is a flag a user has
// to test to understand (final review X-8, pinned by
// TestSharedFlagsReadTheSameOnEveryCommand). Anything true of only one of
// the two commands belongs in that command's Long text, not here.
const (
	emailFlagUsage     = "Atlassian account email; it is the Basic-auth user an API token is sent as, so an API-token login needs one (--oauth does not)"
	siteFlagUsage      = "Atlassian site host, e.g. acme.atlassian.net — the bare host, with no scheme and no path"
	cloudIDFlagUsage   = "record this cloud id instead of looking it up at https://<site>/_edge/tenant_info; needed only where that lookup fails, and it is what makes the command work with no network at all"
	workspaceFlagUsage = "Bitbucket workspace this context works in, e.g. acme: the atl bitbucket commands need it and nothing else supplies it"
)

// expiryWarningWindow is how far ahead of a self-reported API token expiry
// atl starts warning (spec §3.5).
const expiryWarningWindow = 14 * 24 * time.Hour

// maxTokenValidityDays is Atlassian's hard cap on API token validity
// (spec §3.5); a larger number is a typo, not a longer-lived token.
const maxTokenValidityDays = 365

// NewAuthCommand builds `atl auth`. There is deliberately no
// `atl auth token` subcommand: printing a credential to stdout is exactly
// the leak atl exists to avoid (spec §4.7), and TestNoAuthTokenCommand
// pins its absence.
func NewAuthCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "auth",
		Short: "Authenticate atl with Atlassian Cloud",
		Long: `Authenticate atl with Atlassian Cloud.

  atl auth login    store a credential for a context (alias: atl login)
  atl auth logout   delete a context's stored credentials (alias: atl logout)
  atl auth status   report what is stored, and exit 1 if nothing usable is
  atl auth refresh  drop cached access tokens so the next call re-derives them
  atl auth whoami   ask the API which account the credential belongs to
                    (alias: atl whoami)

There is deliberately no ` + "`atl auth token`" + `, the one thing gh has here that atl
does not: gh auth token prints a live credential to stdout, and atl has no
command that hands the secret over. Nor is there ` + "`atl auth switch`" + ` — the
equivalent of a gh account is an atl context, so switching is
` + "`atl context use NAME`" + `.

Which context these commands act on follows the usual precedence:
--context > ATL_CONTEXT > the current context. logout and refresh additionally
accept the name as a positional argument.`,
		Example: `  # Is there a usable credential? Exit 1 says no, as in gh.
  atl auth status

  # Which account does the current context authenticate as?
  atl auth whoami

  # Everything about one context, whichever one is current
  atl auth status --json`,
		Args: cobra.ArbitraryArgs,
		RunE: rejectUnknownSubcommand,
	}
	c.AddCommand(
		NewLoginCommand(),
		NewLogoutCommand(),
		newAuthStatusCommand(),
		newAuthRefreshCommand(),
		NewWhoamiCommand(),
	)
	return c
}

// loginFlags holds `atl login`'s own flags. --site and --email are not in
// the spec's flag table (§3.1), which lists the cross-cutting flags; they
// are needed because the headless recipe in §4.4
// (`printf %s "$TOKEN" | atl login --token-stdin --store file`) has no
// other way to name the site and the Basic-auth user on a fresh machine,
// and §4.7 forbids passing anything secret in argv — neither of these is.
type loginFlags struct {
	site      string
	email     string
	cloudID   string
	workspace string
	products  []string

	tokenStdin bool
	renew      bool
	expiresIn  int

	// OAuth (3LO) half. --oauth selects it explicitly; the client secret
	// arrives through stdin or a file and never through a flag value
	// (spec §4.7).
	oauth             bool
	clientID          string
	clientSecretStdin bool
	clientSecretFile  string
	scopes            []string
	redirectURI       string
	noBrowser         bool
}

// NewLoginCommand builds the login command. It is registered twice: as
// `atl auth login` and as the top-level alias `atl login` (spec §3.1).
func NewLoginCommand() *cobra.Command {
	f := &loginFlags{}
	c := &cobra.Command{
		Use:   "login",
		Short: "Log in to an Atlassian site with OAuth or an API token",
		Long: `Log in to an Atlassian site and store the credential for a context.

A context is a named bundle of site, cloud id, email, products and stored
credentials. The first login creates one, named after the site's first label
(acme.atlassian.net becomes "acme") unless --context says otherwise, and
makes it current.

CHOOSING A MODE — it is a flag, never a question

  Default (no --oauth)  An API token. The token is read from stdin with
                        --token-stdin, or from a hidden prompt at a terminal;
                        never from an argument and never from a flag value.
                        This is the path for headless and CI use, and the
                        documented default for Bitbucket.
  --oauth               Atlassian 3LO for Jira and Confluence: atl refreshes
                        it by itself, so an interactive user signs in far less
                        often.
  --oauth --product bitbucket
                        Bitbucket's own OAuth, an unrelated system.

BRING YOUR OWN APP

  Both OAuth paths are bring-your-own-app, because Atlassian 3LO has neither
  PKCE nor a device flow and demands a client secret at the token exchange —
  which a publicly distributed binary cannot ship. Register a 3LO app in the
  Atlassian Developer Console (for Bitbucket: an OAuth consumer in the
  workspace's own settings, NOT the Developer Console), then pass its id with
  --client-id and its secret with --client-secret-stdin or
  --client-secret-file. Register the callback URL there exactly as
  --redirect-uri spells it, path included: Atlassian matches it verbatim. An
  Atlassian 3LO app never authenticates against Bitbucket at all.

EXPIRY

  For an API token atl asks how long it is valid (1-365 days, or
  --token-expires-in) and warns 14 days before that date; with no answer
  nothing is recorded and nothing is warned about, because an invented date is
  worse than none. An Atlassian 3LO grant has no expiry date at all, only a
  90-day window that every use resets — ` + "`atl auth status`" + ` shows where it
  stands. A Bitbucket OAuth access token refreshes in the background, with no
  warning of its own.

STORAGE

  --store keyring (the default), file (Argon2id + AES-256-GCM, passphrase from
  ATL_STORE_PASSPHRASE or --passphrase-file) or insecure (plaintext, opt-in).
  The choice is recorded on the context, so later commands need no repetition.
  There is no silent fallback: if the keyring is unusable, login exits 1 and
  names those two alternatives rather than writing plaintext by itself.

Exit codes: 0 stored · 1 a usage, store or verification failure · 2 you
cancelled (Ctrl-C, an aborted browser flow, an empty prompt) · 4 the
credential was rejected by Atlassian.`,
		Example: `  # Headless API token: the secret arrives on stdin, never in argv.
  printf '%s' "$ATLASSIAN_API_TOKEN" | atl login --token-stdin --site acme.atlassian.net --email you@example.com --product jira --product confluence --token-expires-in 90

  # Interactive: atl asks for the token and its validity on the terminal.
  atl login --site acme.atlassian.net --email you@example.com

  # Atlassian 3LO for Jira and Confluence (bring your own app).
  atl login --oauth --site acme.atlassian.net --client-id my-3lo-app-id --client-secret-file ./atl-3lo-secret

  # Bitbucket OAuth, a separate system with its own consumer.
  atl login --oauth --product bitbucket --client-id my-consumer-key --client-secret-file ./atl-bitbucket-secret --bitbucket-workspace my-workspace

  # Replace an expiring token without repeating site, email or products.
  printf '%s' "$ATLASSIAN_API_TOKEN" | atl login --renew --context acme --product jira --token-stdin

  # A machine with no keyring, storing the credential in an encrypted file.
  printf '%s' "$ATLASSIAN_API_TOKEN" | ATL_STORE_PASSPHRASE=hunter2 atl login --token-stdin --store file --site acme.atlassian.net --email you@example.com`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runLogin(cmd, f) },
	}
	c.Flags().StringVar(&f.site, "site", "", siteFlagUsage)
	c.Flags().StringVar(&f.email, "email", "", emailFlagUsage)
	c.Flags().StringVar(&f.cloudID, "cloud-id", "", cloudIDFlagUsage)
	c.Flags().StringVar(&f.workspace, "bitbucket-workspace", "", workspaceFlagUsage)
	c.Flags().StringArrayVar(&f.products, "product", nil, "product this credential is for, repeatable: jira, confluence or bitbucket. Default: jira and confluence with a site, bitbucket without one. Each named product is verified and stored separately")
	c.Flags().BoolVar(&f.tokenStdin, "token-stdin", false, "read the API token from stdin (all of it, trailing newline stripped) instead of prompting; the recommended non-interactive path, and it also skips the interactive validity question")
	c.Flags().BoolVar(&f.renew, "renew", false, "replace the credential of an existing context, reusing its site, email, products, store, credential kind and OAuth client id. It renews, it never enrols: an unknown context or an unconfigured --product is an error")
	c.Flags().IntVar(&f.expiresIn, "token-expires-in", 0, "self-reported API token validity in days, 1-365; atl then warns 14 days ahead. Passing 0 explicitly is an error, and leaving it out non-interactively records no expiry and warns about none")
	c.Flags().BoolVar(&f.oauth, "oauth", false, "log in with OAuth instead of an API token: Atlassian 3LO for jira/confluence, or Bitbucket's own OAuth with --product bitbucket. Needs --client-id and a client secret, and opens a browser")
	c.Flags().StringVar(&f.clientID, "client-id", "", "OAuth client id of your own app; not a secret. A 3LO app id from the Atlassian Developer Console, or with --product bitbucket the consumer key from the workspace's OAuth settings. Reused from the context by --renew")
	c.Flags().BoolVar(&f.clientSecretStdin, "client-secret-stdin", false, "read the OAuth client secret from stdin (all of it, trailing newline stripped); takes precedence over --client-secret-file. Cannot share stdin with --token-stdin, which no OAuth login needs")
	c.Flags().StringVar(&f.clientSecretFile, "client-secret-file", "", "read the OAuth client secret from this file (trailing newline stripped); an empty file is an error. The secret is never accepted as a flag value")
	c.Flags().StringArrayVar(&f.scopes, "scope", nil, "OAuth scope to request, repeatable; replaces the default set wholesale. Default for 3LO: read:jira-work read:jira-user for jira, read:confluence-content.all read:confluence-space.summary for confluence, plus offline_access, which is always added there and never for Bitbucket")
	c.Flags().StringVar(&f.redirectURI, "redirect-uri", defaultRedirectURI, "callback URL for the browser flow; http on localhost or 127.0.0.1 only, and atl listens on that port itself. Register it verbatim, path included, wherever the app or consumer is registered")
	c.Flags().BoolVar(&f.noBrowser, "no-browser", false, "print the authorisation URL instead of launching a browser, for a remote session; atl still waits on the local callback port, so the browser must be able to reach it")
	return c
}

func runLogin(cmd *cobra.Command, f *loginFlags) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}

	// --renew takes everything from the context, including *which kind* of
	// credential it holds: renewing an OAuth context must not silently ask
	// for an API token (spec §3.5). Bitbucket OAuth is a separate system
	// from Atlassian 3LO (spec §2.1) with its own route: --oauth alone
	// means Atlassian 3LO (the interactive default oauthProducts falls
	// back to is Jira+Confluence), so reaching Bitbucket's flow needs
	// --oauth --product bitbucket, spelled with the flag that already
	// exists rather than a new one invented for this. --renew reads the
	// same distinction off the existing context instead of asking again.
	//
	// Order matters here (fix round 2, N-1): a context is allowed to serve
	// Jira over 3LO *and* Bitbucket over its own OAuth at once (spec line
	// 424), and contextUsesBitbucketOAuth only inspects the bitbucket
	// product — it says nothing about whether the context *also* uses
	// Atlassian 3LO. Checking it before contextUsesOAuth made every
	// --renew on such a mixed context silently take the Bitbucket branch:
	// the Atlassian 3LO grant the user meant to renew was left untouched,
	// ageing toward its 90-day lapse, while whatever client secret was
	// piped in on --renew --client-secret-stdin went out as HTTP Basic
	// auth to bitbucket.org instead — a cross-provider secret disclosure
	// if that secret was the Atlassian one. The explicit-selection case
	// (--renew --product bitbucket) is checked first and always wins, so a
	// mixed context can still be steered at the Bitbucket grant on
	// purpose; the ambiguous, no-flag case then falls back to whichever
	// this context used *before* Task 12 could reach Bitbucket OAuth at
	// all — Atlassian 3LO, if the context has any — so an existing mixed
	// context's default --renew behaviour is unchanged by this feature.
	// Only a context with no Atlassian 3LO product at all reaches the
	// Bitbucket branch without saying so explicitly.
	//
	// The explicit-selection case also has to consult the context, not
	// just the flag (fix round 3, NEW-1): a flag-only predicate over
	// --product forced --renew --product bitbucket on a context whose
	// bitbucket product is a plain api-token — the documented default for
	// Bitbucket (this file's own --oauth help) — into the Bitbucket *OAuth*
	// route regardless, demanding a consumer client id the user never
	// registered and never asked for. --renew is supposed to take
	// everything, including which kind of credential a product uses, from
	// the context (spec §3.5: "atl login --renew übernimmt alles aus dem
	// bestehenden Kontext").
	//
	// Fix round 4 (R3-1) makes that symmetric. Round 3 taught only the
	// Bitbucket-selecting case to read the context; every other --renew
	// case still ignored --product entirely, so on a Bitbucket-OAuth-only
	// context `atl login --renew --product jira` printed "Logged in …
	// via Bitbucket OAuth", rotated the Bitbucket grant and exited 0 —
	// a flag no code reads, and a success line naming a provider the user
	// did not ask for. The routing now derives the route from *what the
	// context records for the products --product names*, which is the only
	// reading of §3.5 under which the flag means anything:
	//
	//   - one credential kind across the named products → that kind's
	//     route (bitbucket-oauth, atlassian-oauth, or the ordinary
	//     API-token path below the switch);
	//   - a named product this context does not have → a loud error, not
	//     a silent creation: --renew renews, it does not enrol;
	//   - named products of different kinds → a loud error, because one
	//     invocation renews one credential.
	//
	// This also settles round 3's row 12 (NEW-1-residual): on the shape
	// spec line 424 blesses — jira over 3LO, bitbucket over an api-token —
	// `--renew --product bitbucket` used to hit the Atlassian case and be
	// refused, leaving that Bitbucket token unrenewable; it now falls
	// through to the API-token path that can actually renew it.
	//
	// Bare --renew (no --product) keeps the round-2 order below: a mixed
	// context defaults to the Atlassian 3LO grant it used before Task 12
	// could reach Bitbucket OAuth at all, and only a context with no 3LO
	// product reaches the Bitbucket branch without saying so explicitly.
	//
	// The name is resolved with loginContext's own derivation, not with a
	// bare contextName (fix round 5, NEW-5). They used to differ: the
	// switch read only --context and current-context, while loginContext
	// also derives the name from --site. With no current context,
	// `atl login --renew --site acme.atlassian.net --token-stdin` therefore
	// saw name == "", every f.renew predicate below was false, and the run
	// landed on the API-token path with a fully resolved 3LO context —
	// silently rewriting credential_kind to api-token and reporting
	// success. That is exactly the harm
	// TestLoginRenewKeepsAnOAuthContextOnTheOAuthPath exists to prevent,
	// walked around through a second name-resolution path, so there is now
	// only one.
	name := loginContextName(cmd, cfg, f)
	switch {
	case f.oauth && oauthTargetsBitbucketOnly(f):
		return runBitbucketOAuthLogin(cmd, f)
	case f.oauth:
		return runOAuthLogin(cmd, f)
	case f.renew && len(f.products) > 0:
		kind, err := renewSelectionKind(cfg, name, f)
		if err != nil {
			return err
		}
		switch kind {
		case kindBitbucketOAuth:
			return runBitbucketOAuthLogin(cmd, f)
		case kindAtlassianOAuth:
			return runOAuthLogin(cmd, f)
		}
		// kindAPIToken, or a context loginContext will reject anyway:
		// fall out of the switch into the API-token path below.
	case f.renew && contextUsesOAuth(cfg, name):
		return runOAuthLogin(cmd, f)
	case f.renew && contextUsesBitbucketOAuth(cfg, name):
		return runBitbucketOAuthLogin(cmd, f)
	}

	name, existing, err := loginContext(cmd, cfg, f)
	if err != nil {
		return err
	}

	// The store choice is resolved against the context being logged in to,
	// so `atl login --renew` reuses the store the context already lives in
	// without repeating --store (spec §4.2's per-context `store` field).
	sel, err := storeSelection(cmd, contextStoreMode(existing))
	if err != nil {
		return exitcode.NewError(err)
	}

	site := firstNonEmpty(f.site, contextSite(existing))
	email := firstNonEmpty(f.email, contextEmail(existing))
	cloudID := firstNonEmpty(f.cloudID, contextCloudID(existing))
	workspace := firstNonEmpty(f.workspace, contextWorkspace(existing))

	if site == "" && !f.renew && stdinIsTerminal() && siteCanMatter(f, existing) {
		site, err = promptFor(cmd, "Site host (e.g. acme.atlassian.net), empty for a Bitbucket-only context: ")
		if err != nil {
			return err
		}
	}
	if email == "" && stdinIsTerminal() {
		email, err = promptFor(cmd, "Atlassian account email: ")
		if err != nil {
			return err
		}
	}
	if email == "" {
		return exitcode.NewError(errors.New("an API token needs the account email as its Basic-auth user: pass --email"))
	}

	products, err := loginProducts(f, existing, site)
	if err != nil {
		return err
	}
	if site == "" && needsSite(products) {
		return exitcode.NewError(fmt.Errorf("%s needs a site host: pass --site acme.atlassian.net", joinProducts(products)))
	}

	// Open the store before asking for anything: a machine without a usable
	// keyring must fail with the two documented ways out (spec §4.4) rather
	// than after the user has pasted a token.
	st, err := openStore(sel)
	if err != nil {
		return exitcode.NewError(err)
	}

	token, err := readToken(cmd, f.tokenStdin, tokenDestination(site, products))
	if err != nil {
		return err
	}

	expiresAt, err := tokenExpiry(cmd, f)
	if err != nil {
		return err
	}

	client := transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: site}})

	if site != "" && cloudID == "" {
		cloudID, err = fetchCloudID(cmd.Context(), client, "https://"+site)
		if err != nil {
			// FetchCloudID's message already names --cloud-id as the way
			// out (spec §4.2). This is its own failure mode, never an auth
			// error: nothing about the credential was learned here.
			return exitcode.NewError(err)
		}
	}

	authenticator := auth.NewAPIToken(email, token)
	bases := map[product.Product]string{}
	for _, p := range products {
		base, err := probeTokenBase(cmd, client, p, site, cloudID, authenticator)
		if err != nil {
			// Nothing is stored and nothing is classified when the probe
			// rejects the credential (spec §4.3).
			return err
		}
		bases[p] = base
	}

	var undo storeUndo
	for _, p := range products {
		if err := undo.set(st, store.Key(name, string(p), store.KindRefresh), token); err != nil {
			// Put back whatever was there before, for the same reason the
			// config-write failure below is undone.
			undo.rollback(st)
			return exitcode.NewError(fmt.Errorf("storing the %s credential: %w", p, err))
		}
		// The site this credential was just probed against, recorded next
		// to it (C-1). Without it the credential is refused on the next
		// invocation, so a failure here fails the login rather than
		// producing a context that cannot be used.
		if err := recordSiteBinding(&undo, st, store.Key(name, string(p), store.KindSiteBinding), site); err != nil {
			undo.rollback(st)
			return exitcode.NewError(fmt.Errorf("recording the site the %s credential belongs to: %w", p, err))
		}
		// A fresh credential invalidates any cached access token for the
		// same product; leaving it would keep signing requests with the
		// previous login's token until it expired. Recorded too, so a
		// rollback restores the state the login found.
		undo.delete(st, store.Key(name, string(p), store.KindAccess))
	}

	err = withConfig(func(cfg *config.File, _ string) error {
		cc := cfg.Contexts[name]
		if cc == nil {
			cc = &config.Context{}
			cfg.Contexts[name] = cc
		}
		cc.Site = site
		cc.Email = email
		cc.CloudID = cloudID
		// Record where the credential actually went, so no later command
		// needs ATL_STORE to find it again (§4.2). "keyring" is written
		// explicitly rather than left empty only when it was chosen
		// explicitly; the empty default means the same thing.
		cc.Store = sel.Mode
		if workspace != "" {
			cc.BitbucketWorkspace = workspace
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
			pc.CredentialKind = kindAPIToken
			// Recording the probe's answer is what stops every later
			// invocation from paying for it again (spec §4.2,
			// products.*.token_base; baseKind reads exactly this).
			pc.TokenBase = bases[p]
			pc.TokenExpiresAt = expiresAt
		}
		if cfg.CurrentContext == "" {
			cfg.CurrentContext = name
		}
		return nil
	})
	if err != nil {
		// A lock timeout or a failed save must not leave the token sitting
		// in the store under a context that does not exist: that is a
		// failed login that silently creates an orphan credential (review
		// round 1, I-1). It must equally not *delete* what was there
		// before: on a re-login — `--renew`, or any second login to an
		// existing context — Set overwrote a working credential, and an
		// unconditional delete would turn a lock collision with a
		// concurrent atl into a silent logout of a context that is still
		// in the config (review round 2, N-1).
		undo.rollback(st)
		return err
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Logged in to context %q", name)
	if site != "" {
		fmt.Fprintf(out, " (site %s)", site)
	}
	fmt.Fprintf(out, " for %s.\n", joinProducts(products))
	if expiresAt != nil {
		fmt.Fprintf(out, "Token validity recorded as %s; atl warns %d days before that.\n",
			expiresAt.Format("2006-01-02"), int(expiryWarningWindow.Hours()/24))
	} else {
		fmt.Fprintln(out, "No token validity recorded, so atl will not warn before this token expires.")
	}
	return nil
}

// contextUsesOAuth reports whether any product of the named context is
// already an Atlassian 3LO context.
func contextUsesOAuth(cfg *config.File, name string) bool {
	cc := cfg.Contexts[name]
	if cc == nil {
		return false
	}
	for _, p := range productsOf(cc) {
		if cc.Products[string(p)].CredentialKind == kindAtlassianOAuth {
			return true
		}
	}
	return false
}

// contextUsesBitbucketOAuth is contextUsesOAuth's Bitbucket counterpart:
// --renew reads which of the two OAuth systems (spec §2.1) an existing
// context uses from the recorded credential_kind, the same way it already
// does for Atlassian 3LO, rather than asking again.
func contextUsesBitbucketOAuth(cfg *config.File, name string) bool {
	cc := cfg.Contexts[name]
	if cc == nil {
		return false
	}
	// productConfig, not a direct map index: an unconfigured bitbucket
	// product is a nil map entry, and indexing straight into cc.Products
	// the way contextUsesOAuth's loop does is only safe there because
	// productsOf already filtered out the nils.
	return productConfig(cc, product.Bitbucket).CredentialKind == kindBitbucketOAuth
}

// renewSelectionKind answers which credential kind `--renew --product …`
// selected, by reading what the context records for the named products —
// never by reading the flag alone (fix round 4, R3-1; fix round 3, NEW-1).
// The caller routes the two OAuth kinds; every other answer — kindAPIToken,
// or the empty string when there is no context to read — falls through to
// the ordinary API-token path. An unrecorded credential_kind is read as an
// API token, the same reading allAPIToken makes.
//
// It is only called with --renew and at least one --product.
func renewSelectionKind(cfg *config.File, name string, f *loginFlags) (string, error) {
	ps, err := parseProducts(f.products)
	if err != nil {
		return "", exitcode.NewError(err)
	}
	cc := cfg.Contexts[name]
	if cc == nil {
		// loginContext reports an unnamed or unknown context with the
		// message that says what to do about it; there is nothing to
		// decide from a context that does not exist.
		return "", nil
	}
	var kinds []string
	for _, p := range ps {
		pc, ok := cc.Products[string(p)]
		if !ok || pc == nil {
			// Enrolling a new product is a login, not a renewal. Doing it
			// silently is what let `--renew --product jira` on a
			// Bitbucket-only context look like it had configured Jira.
			return "", exitcode.NewError(fmt.Errorf("--renew renews what context %q already has, and it has no %s credential (it is configured for %s): run `%s` to add one", name, p, joinProducts(productsOf(cc)), enrolCommand(name, cc, p)))
		}
		kind := pc.CredentialKind
		if kind == "" {
			kind = kindAPIToken
		}
		// The config is not only written by `atl config set`, which now
		// refuses this pairing (fix round 5, NEW-3) — the file is meant to
		// be editable by hand (spec §4.2). A hand-written `jira:
		// credential_kind: bitbucket-oauth` would otherwise route
		// `--renew --product jira --client-secret-stdin` into the
		// Bitbucket flow, which authenticates Bitbucket whatever
		// --product says, and post that secret to bitbucket.org as HTTP
		// Basic auth. Checked here rather than trusted, because this is
		// the line that turns the recorded kind into a provider.
		if err := checkKindForProduct(string(p), kind); err != nil {
			return "", exitcode.NewError(fmt.Errorf("context %q records %s for %s, which cannot be right: %w", name, kind, p, err))
		}
		if !containsString(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	if len(kinds) > 1 {
		// Two kinds means two separate credentials — a 3LO grant and a
		// Bitbucket consumer, say — and one run renews one of them. Picking
		// either silently would leave the other unrenewed while reporting
		// success.
		return "", exitcode.NewError(fmt.Errorf("context %q authenticates %s with different credential kinds (%s), and one --renew renews one credential: run it once per --product", name, joinProducts(ps), strings.Join(kinds, " and ")))
	}
	return kinds[0], nil
}

// renewCommand spells the renewal of one product's credential in one
// context. Both callers used to print a bare `atl login --renew` (fix round
// 5, NEW-6), which reads the *current* context and, without --product, the
// context's providers in a fixed order: on `jira: api-token` +
// `bitbucket: bitbucket-oauth` a warning about an expiring Jira API token
// advised a command that launches a Bitbucket browser flow and fails on a
// missing --client-id. Naming both is what round 4 made work.
func renewCommand(ctxName string, p product.Product) string {
	return fmt.Sprintf("atl login --renew --context %s --product %s", ctxName, p)
}

// enrolCommand spells the login that would add product p to context cc,
// including the flags that login would otherwise stop on. Printing the bare
// `atl login --product jira` would be advice that cannot work on the very
// context this message is about: a Bitbucket-only context has no site and
// often no email, and an API-token login refuses without both (§4.4's
// headless recipe passes exactly these). The placeholders are the only
// values atl cannot know.
func enrolCommand(name string, cc *config.Context, p product.Product) string {
	cmd := fmt.Sprintf("atl login --context %s --product %s", name, p)
	if needsSite([]product.Product{p}) && contextSite(cc) == "" {
		cmd += " --site <host>"
	}
	if contextEmail(cc) == "" {
		cmd += " --email <you@example.com>"
	}
	return cmd
}

// loginCommandFor spells the one login that gives context `name` a working
// credential for product p, chosen from what the context actually records
// (final review X-3, X-5). It is the single answer to "the credential is
// missing or was rejected, what do I run?", and it exists because the two
// halves of that answer were being picked by hand at each site and picked
// wrong:
//
//   - On an OAuth context, `atl login` without --oauth takes the API-token
//     path, exits 0, and rewrites credential_kind to api-token — stranding
//     the recorded oauth.client_id and making the refresh token in the
//     store unreachable. --renew reads the kind off the context instead of
//     being told, so it stays on the provider the context is already on and
//     reuses the recorded client id.
//   - On an api-token context, --renew is refused outright when the product
//     has no section in the config yet ("it has no jira credential"), which
//     is exactly the shape `atl context create` leaves behind. enrolCommand
//     is the form that works there, placeholders included.
//
// Every message that prints it is covered by a test that runs the result.
func loginCommandFor(name string, cc *config.Context, p product.Product) string {
	if isOAuthKind(productConfig(cc, p).CredentialKind) {
		return renewCommand(name, p)
	}
	return enrolCommand(name, cc, p)
}

// renewCommandsFor spells one renewal per product the context configures,
// because one `atl login --renew` replaces one product's credential and a
// context may hold several. A context with no product section yet has
// nothing to renew, so the enrolling form is offered instead.
func renewCommandsFor(name string, cc *config.Context) []string {
	ps := productsOf(cc)
	if len(ps) == 0 {
		return []string{enrolCommand(name, cc, product.Jira)}
	}
	cmds := make([]string, 0, len(ps))
	for _, p := range ps {
		cmds = append(cmds, renewCommand(name, p))
	}
	return cmds
}

// joinCommands renders a list of commands as backticked alternatives, so
// backtickedCommands can extract every one of them and a test can run each.
func joinCommands(cmds []string) string {
	quoted := make([]string, 0, len(cmds))
	for _, c := range cmds {
		quoted = append(quoted, "`"+c+"`")
	}
	return strings.Join(quoted, " or ")
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// oauthTargetsBitbucketOnly reports whether --oauth was combined with
// --product bitbucket and nothing else. That is the only signal that picks
// the Bitbucket OAuth route over the Atlassian 3LO one: Bitbucket OAuth is
// a separate system (spec §2.1) that authenticates a different product
// than the two --oauth already covers, and --product is the flag the spec
// already lists (§3.1) rather than a provider-selector flag invented for
// this. A mix of bitbucket with jira/confluence is rejected downstream by
// oauthProducts precisely because one --oauth invocation cannot mean both
// systems at once.
func oauthTargetsBitbucketOnly(f *loginFlags) bool {
	if len(f.products) == 0 {
		return false
	}
	ps, err := parseProducts(f.products)
	if err != nil || len(ps) != 1 {
		return false
	}
	return ps[0] == product.Bitbucket
}

// storeUndo records what a sequence of store writes replaced, so a failure
// can put the store back exactly as it was found. Deleting the keys that
// were written is not enough: on a re-login the write overwrote a working
// credential, and deleting it would make a failed login worse than no
// login at all (review round 2, N-1).
type storeUndo struct {
	entries []undoEntry
}

// priorState is what a key looked like before this run touched it.
type priorState int

const (
	// priorMissing: the store answered ErrNotFound, so the key genuinely
	// did not exist and undoing the write means deleting it again.
	priorMissing priorState = iota
	// priorPresent: the store returned a value, which the rollback puts
	// back.
	priorPresent
	// priorUnknown: the read failed for a reason other than "not found" —
	// a file store that cannot decrypt, a keyring erroring transiently.
	// The key may well hold a working credential, so the rollback leaves
	// it alone. Deleting it would be the N-1 harm re-entered through the
	// read path (review round 3, N-4), and silently, since the read error
	// is otherwise discarded.
	priorUnknown
)

type undoEntry struct {
	key      string
	prior    priorState
	previous string
}

// record captures the current value of key, once. A key touched twice is
// recorded at its original value, never at an intermediate one.
func (u *storeUndo) record(st store.Store, key string) {
	for _, e := range u.entries {
		if e.key == key {
			return
		}
	}
	prev, err := st.Get(key)
	switch {
	case err == nil:
		u.entries = append(u.entries, undoEntry{key: key, prior: priorPresent, previous: prev})
	case errors.Is(err, store.ErrNotFound):
		u.entries = append(u.entries, undoEntry{key: key, prior: priorMissing})
	default:
		u.entries = append(u.entries, undoEntry{key: key, prior: priorUnknown})
	}
}

func (u *storeUndo) set(st store.Store, key, value string) error {
	u.record(st, key)
	return st.Set(key, value)
}

func (u *storeUndo) delete(st store.Store, key string) {
	u.record(st, key)
	_ = st.Delete(key)
}

// rollback restores every recorded key to the value it had before,
// deleting only those the store said were absent and leaving alone those
// it could not read. Errors are discarded: this runs on an already-failing
// path and the caller's own error is the one worth reporting.
func (u *storeUndo) rollback(st store.Store) {
	for i := len(u.entries) - 1; i >= 0; i-- {
		e := u.entries[i]
		switch e.prior {
		case priorPresent:
			_ = st.Set(e.key, e.previous)
		case priorMissing:
			_ = st.Delete(e.key)
		case priorUnknown:
			// Deliberately nothing: better a possible leftover than a
			// deleted credential we were never able to see.
		}
	}
}

// loginContext resolves which context this login writes to and returns the
// existing entry, if any. --renew insists the context already exists,
// because its whole purpose is to reuse what is recorded there (§3.5).
func loginContext(cmd *cobra.Command, cfg *config.File, f *loginFlags) (string, *config.Context, error) {
	name := loginContextName(cmd, cfg, f)
	if f.renew && name == "" {
		return "", nil, exitcode.NewError(errors.New("--renew needs an existing context: pass --context NAME or set a current context"))
	}
	if name == "" && f.site == "" {
		return "", nil, exitcode.NewError(errors.New("no context name could be derived: pass --site (the name comes from its first label) or --context NAME"))
	}
	if !config.ValidContextName(name) {
		return "", nil, exitcode.NewError(fmt.Errorf("context name %q must match [A-Za-z0-9_-]+: it forms part of the keyring key", name))
	}
	existing := cfg.Contexts[name]
	if f.renew && existing == nil {
		return "", nil, exitcode.NewError(fmt.Errorf("--renew: no context %q to renew; run `atl login --context %[1]s` without --renew first", name))
	}
	return name, existing, nil
}

// loginContextName is the one place a login resolves which context it is
// about: --context or the current context, and otherwise the name --site
// implies. Both runLogin's routing switch and loginContext call it, because
// when they each had their own answer the switch routed a --site-named
// context as if it did not exist (fix round 5, NEW-5).
func loginContextName(cmd *cobra.Command, cfg *config.File, f *loginFlags) string {
	name := contextName(cmd, cfg)
	if name == "" && f.site != "" {
		name = deriveContextName(f.site)
	}
	return name
}

// deriveContextName turns a site host into a context name: the first label
// of acme.atlassian.net is "acme" (spec §4.4b). Characters the keyring key
// cannot carry are replaced rather than rejected, so a custom domain still
// produces a usable default.
func deriveContextName(site string) string {
	label := site
	if i := strings.IndexRune(label, '.'); i > 0 {
		label = label[:i]
	}
	var b strings.Builder
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return b.String()
}

// loginProducts decides which products this credential is stored for. The
// probe runs only for products in this list (spec §4.3), so it is also the
// list of probes that must succeed.
func loginProducts(f *loginFlags, existing *config.Context, site string) ([]product.Product, error) {
	if len(f.products) > 0 {
		return parseProducts(f.products)
	}
	if ps := productsOf(existing); len(ps) > 0 {
		return ps, nil
	}
	if site == "" {
		return []product.Product{product.Bitbucket}, nil
	}
	// A site-backed login covers the two products that live on that site.
	// Bitbucket is a separate system with its own workspace and no cloud
	// id, so it is opted into with --product bitbucket rather than probed
	// into existence here.
	return []product.Product{product.Jira, product.Confluence}, nil
}

func parseProducts(raw []string) ([]product.Product, error) {
	var out []product.Product
	for _, r := range raw {
		p, err := parseProduct(r)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// siteCanMatter reports whether asking for a site host can still change
// the outcome. A login that already names only Bitbucket — by flag or by
// what the context is configured for — has nothing to do with a site, and
// asking anyway would be a question whose only correct answer is silence.
func siteCanMatter(f *loginFlags, existing *config.Context) bool {
	if len(f.products) > 0 {
		ps, err := parseProducts(f.products)
		if err != nil {
			// The bad product name is reported a few lines later, where
			// the error can be returned; here the safe answer is "ask".
			return true
		}
		return needsSite(ps)
	}
	if ps := productsOf(existing); len(ps) > 0 {
		return needsSite(ps)
	}
	return true
}

// needsSite reports whether any product in ps lives on the Atlassian site
// host. Bitbucket does not: it has its own origin and no cloud id.
func needsSite(ps []product.Product) bool {
	for _, p := range ps {
		if p != product.Bitbucket {
			return true
		}
	}
	return false
}

// probeTokenBase answers which base an api-token authenticates against and
// returns the token_base value to record. Bitbucket is never probed: both
// token kinds use api.bitbucket.org, so there is nothing to classify
// (spec §4.3).
func probeTokenBase(cmd *cobra.Command, client *http.Client, p product.Product, site, cloudID string, a auth.Authenticator) (string, error) {
	if p == product.Bitbucket {
		return "", nil
	}
	kind, err := probeCredentialKind(cmd.Context(), client, p, site, cloudID, a)
	if err != nil {
		return "", err
	}
	switch kind {
	case product.KindClassicToken:
		return tokenBaseSite, nil
	case product.KindScopedToken:
		return tokenBaseGateway, nil
	default:
		return "", exitcode.NewError(fmt.Errorf("the probe classified %s as %q, which is not a token base", p, kind))
	}
}

// readToken gets the credential from stdin or a hidden prompt — never from
// an argument (spec §4.7).
//
// destination is the host the token will be sent to, and it is part of the
// prompt rather than of the confirmation afterwards (final review, closing
// round). `atl login --renew` on a context whose `site` was rewritten by
// hand is the one path that still hands a *fresh* credential to a host of
// someone else's choosing — the stored one is already refused by the site
// binding — and the bare "API token: " prompt named that host only in the
// success line printed once the token was already gone. A secret is only
// given knowingly if the reader can see where it goes before typing it.
func readToken(cmd *cobra.Command, fromStdin bool, destination string) (string, error) {
	if fromStdin {
		raw, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return "", exitcode.NewError(fmt.Errorf("reading the token from stdin: %w", err))
		}
		token := strings.TrimRight(string(raw), "\r\n")
		if token == "" {
			return "", exitcode.NewError(errors.New("--token-stdin was given but stdin was empty"))
		}
		if err := registerSuppliedCredential("the token on stdin", token); err != nil {
			return "", err
		}
		return token, nil
	}
	if !stdinIsTerminal() {
		return "", exitcode.NewError(errors.New("no terminal to prompt on: pipe the token in with --token-stdin (atl never accepts a token as an argument)"))
	}
	token, err := readSecret(cmd, "API token", destination)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", exitcode.NewCancel(errors.New("no token entered"))
	}
	if err := registerSuppliedCredential("the token", token); err != nil {
		return "", err
	}
	return token, nil
}

// tokenDestination names the hosts an API token entered at the prompt will
// be sent to, for the products this login is for.
//
// The site is not the answer on its own, which is what the first version
// got wrong: `atl login --renew --product bitbucket` on a context that has
// a site prompted "API token for acme.atlassian.net", and the token then
// went to api.bitbucket.org and never to the site at all (spec §2.2 —
// Bitbucket has one base for both token kinds and no site concept). The
// host is not attacker-chosen there, so nothing leaked; but a prompt that
// names the wrong destination teaches the reader not to read it, and this
// prompt is the last moment before a secret is typed.
//
// For Jira and Confluence the site *is* the destination: the login probes
// the site base and the gateway base the site resolves to (spec §4.3), so
// the host named is a host the token is sent to. A login covering both
// worlds names both.
func tokenDestination(site string, products []product.Product) string {
	var hosts []string
	for _, p := range products {
		host := site
		if p == product.Bitbucket {
			host = bitbucketAPIHost()
		}
		if host == "" {
			continue
		}
		hosts = appendUnique(hosts, host)
	}
	if len(hosts) == 0 {
		// No product said anything: a site-less context is Bitbucket-only
		// (spec §4.2), and one with a site is verified against it.
		if site != "" {
			return site
		}
		return bitbucketAPIHost()
	}
	return strings.Join(hosts, " and ")
}

// bitbucketAPIHost is derived rather than spelled again: product.BaseURL is
// the single authority for where a Bitbucket credential goes, and a second
// literal here would be the thing that goes stale.
func bitbucketAPIHost() string {
	base, err := product.BaseURL(product.Bitbucket, product.KindClassicToken, "", "")
	if err != nil {
		return "Bitbucket"
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return base
	}
	return u.Host
}

// registerSuppliedCredential registers a credential atl was handed — by a
// person at a prompt, by a pipe, by a file — and refuses one too short for
// transport.Redact to mask (final review I-3). Storing such a token would
// make it permanently unmaskable in every later run's output, so the
// refusal happens before anything is written down. auth.validateToken is
// the same rule on the credential_exec path, and its comment carries the
// reasoning for choosing this over lowering the redaction floor.
func registerSuppliedCredential(what, secret string) error {
	if !transport.Maskable(secret) {
		return exitcode.NewError(fmt.Errorf("%s is %d characters, and atl refuses a credential shorter than %d: it could not mask a value that short in its own output (spec §4.5) without corrupting unrelated text, so it would be a secret atl is unable to keep", what, len(secret), transport.MinSecretLen))
	}
	transport.RegisterSecret(secret)
	return nil
}

// tokenExpiry turns --token-expires-in, or the interactive question, into
// the date to record. With no answer nothing is recorded and no warning is
// ever invented (spec §3.5).
func tokenExpiry(cmd *cobra.Command, f *loginFlags) (*time.Time, error) {
	days := 0
	if cmd.Flags().Changed("token-expires-in") {
		// An explicitly passed value is validated even when it is 0: a
		// silently ignored --token-expires-in 0 would leave the user
		// believing a validity had been recorded when none was.
		return validityDate(f.expiresIn)
	} else if stdinIsTerminal() && !f.tokenStdin {
		answer, err := promptFor(cmd, fmt.Sprintf("How many days is this token valid? (1-%d, empty to skip): ", maxTokenValidityDays))
		if err != nil {
			return nil, err
		}
		if answer == "" {
			return nil, nil
		}
		n, err := strconv.Atoi(answer)
		if err != nil {
			return nil, exitcode.NewError(fmt.Errorf("token validity %q is not a number of days", answer))
		}
		days = n
	}
	if days == 0 {
		return nil, nil
	}
	return validityDate(days)
}

// validityDate turns an answered number of days into the date to record,
// rejecting anything outside Atlassian's 1-365 range rather than clamping
// it: a clamped value would be a date atl invented (spec §3.5).
func validityDate(days int) (*time.Time, error) {
	if days < 1 || days > maxTokenValidityDays {
		return nil, exitcode.NewError(fmt.Errorf("token validity must be between 1 and %d days, got %d", maxTokenValidityDays, days))
	}
	t := timeNow().Add(time.Duration(days) * 24 * time.Hour).UTC()
	return &t, nil
}

// NewLogoutCommand builds `atl auth logout` / `atl logout`.
func NewLogoutCommand() *cobra.Command {
	var purge bool
	c := &cobra.Command{
		// The optional positional context name is spelled out, like
		// every sibling that takes one (`context show [NAME]`,
		// `context delete [NAME]`). Both this command and `auth refresh`
		// accepted one and documented neither, so the only way to learn
		// it was to read runLogout (final review X-7).
		Use:   "logout [NAME]",
		Short: "Delete the stored credentials of a context",
		Long: `Delete every stored credential of a context: the API/refresh token, the
cached access token, the OAuth client secret and the recorded site binding.

NAME is optional; without it the usual precedence decides
(--context > ATL_CONTEXT > the current context).

The context line itself stays in the config, so ` + "`atl login --renew`" + ` keeps
working and needs nothing repeated; --purge removes that line as well.

This only deletes locally. Nothing is revoked at Atlassian or Bitbucket —
that is only possible in their web UIs, and logout prints the three URLs.`,
		Example: `  # Log the current context out, keeping its configuration
  atl logout

  # A named context, configuration and all
  atl logout acme --purge`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLogout(cmd, args, purge)
		},
	}
	c.Flags().BoolVar(&purge, "purge", false, "also remove the context's line from the config file, not just its credentials; without it the context stays and can be renewed")
	return c
}

func runLogout(cmd *cobra.Command, args []string, purge bool) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}
	arg := ""
	if len(args) == 1 {
		arg = args[0]
	}
	name, err := resolveContextName(arg, contextName(cmd, cfg), cfg)
	if err != nil {
		return err
	}
	cc := cfg.Contexts[name]
	if cc == nil {
		return exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", name))
	}

	st, err := openStoreForContext(cmd, cc)
	if err != nil {
		return err
	}
	keys := contextKeys(st, name, cc)
	if err := deleteKeys(st, keys); err != nil {
		return exitcode.NewError(err)
	}

	if purge {
		err = withConfig(func(cfg *config.File, _ string) error {
			delete(cfg.Contexts, name)
			if cfg.CurrentContext == name {
				cfg.CurrentContext = ""
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Removed %d stored credential entries for context %q (refresh, access and client-secret for %s).\n",
		len(keys), name, joinProducts(productsOf(cc)))
	if purge {
		fmt.Fprintf(out, "Removed the context %q from the config.\n", name)
	} else {
		fmt.Fprintf(out, "The context %q stays in the config so `atl login --renew` keeps working; --purge removes it.\n", name)
	}
	fmt.Fprintln(out, "This did not revoke anything at Atlassian: that is only possible in the web UI.")
	fmt.Fprintf(out, "  API tokens:            %s\n", apiTokenRevokeURL)
	fmt.Fprintf(out, "  Atlassian app grants:  %s\n", grantRevokeURL)
	fmt.Fprintf(out, "  Bitbucket consumers:   %s\n", bitbucketRevokeURL)
	return nil
}

// newAuthRefreshCommand builds `atl auth refresh`. It drops the cached
// access tokens so the next call re-derives them (spec §4.4's cache is
// what would otherwise keep serving the old one for up to two hours).
func newAuthRefreshCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "refresh [NAME]",
		Short: "Drop cached access tokens so the next call re-derives them",
		Long: `Drop the cached OAuth access tokens of a context, so the next command
exchanges the refresh token for a new one instead of using the cached copy
for up to another two hours.

NAME is optional; without it the usual precedence decides
(--context > ATL_CONTEXT > the current context).

This makes sense only for an OAuth context. API tokens are not rotated and
have no cached access token, so on such a context this drops nothing and says
which login would replace the token instead. It talks to no network itself.`,
		Example: `  # Force the current OAuth context to re-derive its access token
  atl auth refresh

  # A named context
  atl auth refresh acme`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := loadConfig()
			if err != nil {
				return err
			}
			arg := ""
			if len(args) == 1 {
				arg = args[0]
			}
			name, err := resolveContextName(arg, contextName(cmd, cfg), cfg)
			if err != nil {
				return err
			}
			cc := cfg.Contexts[name]
			if cc == nil {
				return exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", name))
			}
			st, err := openStoreForContext(cmd, cc)
			if err != nil {
				return err
			}
			// Two products sharing one 3LO grant share one cached access
			// token, so the keys are deduplicated before deleting: without
			// that, the second product would find its own key already gone
			// and the count would claim more than was there.
			var dropped []string
			seen := map[string]bool{}
			for _, p := range productsOf(cc) {
				key := credentialKeyFor(name, cc, p, store.KindAccess)
				if seen[key] {
					continue
				}
				seen[key] = true
				if _, err := st.Get(key); err != nil {
					continue
				}
				if err := st.Delete(key); err != nil && !errors.Is(err, store.ErrNotFound) {
					return exitcode.NewError(err)
				}
				dropped = append(dropped, string(p))
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Dropped %d cached access tokens for context %q.\n", len(dropped), name)
			if allAPIToken(cc) {
				// Named, not bare (final review X-5). `atl auth refresh
				// --context other` used to answer with `atl login --renew`,
				// which reads the *current* context — so on the shape this
				// very command exists to support, two contexts, the advice
				// replaced the token of the one the user was not asking
				// about. The name is in hand three lines up.
				fmt.Fprintf(out, "This context authenticates with API tokens, which are not rotated; run %s to replace one.\n", joinCommands(renewCommandsFor(name, cc)))
			}
			return nil
		},
	}
	return c
}

func allAPIToken(cc *config.Context) bool {
	for _, p := range productsOf(cc) {
		if k := cc.Products[string(p)].CredentialKind; k != kindAPIToken && k != "" {
			return false
		}
	}
	return true
}

// newAuthStatusCommand builds `atl auth status`. It reads the config and
// the store and never the network, which is why it is one of the commands
// that must work on a machine that has never logged in (spec §4.4b).
func newAuthStatusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show what atl knows about each context's credentials",
		Long: `Show what atl knows about every configured context: site, email, products,
credential kind, which base a token authenticates against, whether a
credential is actually stored, a self-reported token expiry, and for an
Atlassian 3LO grant the last rotation plus the date the 90-day window lapses.

It reads the config and the credential stores only, never the network, so it
works on a machine that has never logged in.

Exit 1 means no context has a usable credential — the same convention as
` + "`gh auth status`" + `, so ` + "`if atl auth status; then …; fi`" + ` answers the question a
script is really asking. "Could not read the store" is reported as its own
message rather than as a missing credential, and the report is printed in
every case, including with --json: the verdict is in the exit code, not
instead of the output.`,
		Example: `  # Human-readable, and a yes/no answer in the exit code
  atl auth status

  # The same report as JSON for a script to consume
  atl auth status --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runAuthStatus(cmd) },
	}
}

type productStatus struct {
	Product        string `json:"product"`
	CredentialKind string `json:"credential_kind,omitempty"`
	TokenBase      string `json:"token_base,omitempty"`
	TokenExpiresAt string `json:"token_expires_at,omitempty"`
	LastRotationAt string `json:"last_rotation_at,omitempty"`
	// GrantLapsesAt is the last rotation plus the 90-day inactivity
	// window. It is shown always, not as a warning: a reliable expiry
	// warning for 3LO is structurally impossible (spec §3.5), so the
	// honest form is the date itself, next to the rotation it is computed
	// from. It moves forward on every use.
	GrantLapsesAt string `json:"grant_lapses_at,omitempty"`
	// Stored is tri-state on purpose: true, false, or absent when the
	// store this context names could not be read. Emitting false there
	// would make a degraded keyring indistinguishable from a genuine
	// logout in the one output a program actually consumes (review round
	// 3, N-5). StoreReadable carries the same fact positively, so a
	// consumer does not have to reason about a missing key.
	Stored        *bool `json:"credential_stored,omitempty"`
	StoreReadable bool  `json:"store_readable"`
}

type contextStatus struct {
	Name     string          `json:"name"`
	Site     string          `json:"site,omitempty"`
	Email    string          `json:"email,omitempty"`
	Current  bool            `json:"current"`
	Products []productStatus `json:"products"`
}

type authStatus struct {
	Contexts []contextStatus `json:"contexts"`
	Orphans  []string        `json:"orphan_credentials"`
	// Stores is every credential store this run tried to open and whether
	// it could be read, so `--json` alone answers "is this an absent
	// credential or an unreadable store?" (review round 3, N-5).
	Stores []storeStatus `json:"stores"`
}

func runAuthStatus(cmd *cobra.Command) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}

	// A store may be unavailable on a fresh machine, and different
	// contexts may live in different stores now that the choice is
	// recorded per context. Neither is a reason for this command to fail:
	// it is the one a user runs to find out what is going on (spec §4.4b),
	// so an unreadable store becomes a note on stderr and the columns it
	// would have filled stay empty. Only the stores the config actually
	// names are opened — status reports on configured contexts, and
	// probing a keyring no context refers to would just warn about its
	// absence.
	scan := scanStores(cmd, configuredStoreModes(cfg), cmd.ErrOrStderr())

	status := authStatus{Contexts: []contextStatus{}, Orphans: []string{}, Stores: scan.Status}
	if status.Stores == nil {
		status.Stores = []storeStatus{}
	}
	for _, name := range sortedContextNames(cfg) {
		cc := cfg.Contexts[name]
		cs := contextStatus{
			Name:     name,
			Site:     cc.Site,
			Email:    cc.Email,
			Current:  cfg.CurrentContext == name,
			Products: []productStatus{},
		}
		for _, p := range productsOf(cc) {
			pc := cc.Products[string(p)]
			ps := productStatus{
				Product:        string(p),
				CredentialKind: pc.CredentialKind,
				TokenBase:      pc.TokenBase,
			}
			if pc.TokenExpiresAt != nil {
				ps.TokenExpiresAt = pc.TokenExpiresAt.Format("2006-01-02")
			}
			if pc.LastRotationAt != nil {
				ps.LastRotationAt = pc.LastRotationAt.Format(time.RFC3339)
				if pc.CredentialKind == kindAtlassianOAuth {
					ps.GrantLapsesAt = auth.GrantLapsesAt(*pc.LastRotationAt).Format("2006-01-02")
				}
			}
			if scan.modeReadable(cc.Store) {
				stored := anyStoreHas(scan.Stores, credentialKeyFor(name, cc, p, store.KindRefresh))
				ps.Stored = &stored
				ps.StoreReadable = true
			}
			cs.Products = append(cs.Products, ps)
			warnTokenExpiry(cmd.ErrOrStderr(), name, p, pc, timeNow())
			warnGrantAge(cmd.ErrOrStderr(), name, p, pc, timeNow())
		}
		status.Contexts = append(status.Contexts, cs)
	}

	status.Orphans = orphanKeys(scan.Stores, cfg)
	if len(status.Orphans) > 0 {
		// The orphan notice is a diagnostic, so it goes to stderr in every
		// output mode (spec §3.3): a script consuming --json still gets
		// clean JSON on stdout, and the human watching still learns that
		// there are secrets lying around with no context to reach them.
		fmt.Fprintf(cmd.ErrOrStderr(), "atl: %d stored credential entries belong to no context; run `atl context delete --orphans` to remove them\n", len(status.Orphans))
	}

	// The report is written first and the verdict returned afterwards, in
	// every output mode: a script running `atl auth status --json` gets
	// its JSON on stdout and the answer in the exit code, not one or the
	// other (spec §3.3, §3.4).
	out := cmd.OutOrStdout()
	opts := render.DetectOptions(render.AsFile(out), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), "", "")
	if opts.UseJSON() {
		if err := render.JSON(out, status, opts); err != nil {
			return err
		}
		return loggedInVerdict(status, scan)
	}

	if len(status.Contexts) == 0 {
		fmt.Fprintln(out, "No contexts are configured.")
	}
	for _, cs := range status.Contexts {
		marker := " "
		if cs.Current {
			marker = "*"
		}
		fmt.Fprintf(out, "%s %s\n", marker, cs.Name)
		if cs.Site != "" {
			fmt.Fprintf(out, "    site:  %s\n", cs.Site)
		}
		if cs.Email != "" {
			fmt.Fprintf(out, "    email: %s\n", cs.Email)
		}
		for _, ps := range cs.Products {
			stored := "credential store unreadable"
			if ps.Stored != nil {
				stored = "no credential stored"
				if *ps.Stored {
					stored = "credential stored"
				}
			}
			fmt.Fprintf(out, "    %-11s %s", ps.Product, ps.CredentialKind)
			if ps.TokenBase != "" {
				fmt.Fprintf(out, " against the %s base", ps.TokenBase)
			}
			fmt.Fprintf(out, ", %s", stored)
			if ps.TokenExpiresAt != "" {
				fmt.Fprintf(out, ", expires %s", ps.TokenExpiresAt)
			}
			if ps.LastRotationAt != "" {
				fmt.Fprintf(out, ", last rotation %s", ps.LastRotationAt)
			}
			if ps.GrantLapsesAt != "" {
				fmt.Fprintf(out, ", unused the grant lapses %s", ps.GrantLapsesAt)
			}
			fmt.Fprintln(out)
		}
	}
	if len(status.Orphans) > 0 {
		fmt.Fprintf(out, "\n%d stored credential entries belong to no context: run `atl context delete --orphans` to remove them.\n", len(status.Orphans))
		for _, k := range status.Orphans {
			fmt.Fprintf(out, "    %s\n", k)
		}
	}
	return loggedInVerdict(status, scan)
}

// loggedInVerdict turns the gathered report into an exit code. gh exits 1
// when nobody is logged in, and scripts and agents are trained on that:
// `if atl auth status; then …` has to mean "there is a usable credential"
// rather than "the command ran". §4.4b's exemption is about not *demanding*
// a login to run at all, which is why the report above is produced either
// way — the exit code carries the answer, not a refusal.
//
// "Found nothing" and "could not look" are reported as different things
// (review round 2, N-3). A degraded keyring saying "run atl login" is the
// same false logout the recorded `store` field exists to prevent, just
// moved from the flag to the verdict. The exit code set (spec §3.4) has no
// spare value to separate them — 2 means user cancellation and 4 is
// reserved for authentication, which this is not — so both are exit 1 and
// the distinction is carried by the message.
func loggedInVerdict(status authStatus, scan storeScan) error {
	for _, cs := range status.Contexts {
		for _, ps := range cs.Products {
			if ps.Stored != nil && *ps.Stored {
				return nil
			}
		}
	}
	if scan.anyUnavailable() {
		return exitcode.NewError(fmt.Errorf("could not read the %s credential store, so whether you are logged in is unknown; this is not a missing credential", strings.Join(scan.unavailableLabels(), ", ")))
	}
	return exitcode.NewError(errors.New("no context has a stored credential: run atl login"))
}

func anyStoreHas(stores []store.Store, key string) bool {
	for _, st := range stores {
		if _, err := st.Get(key); err == nil {
			return true
		}
	}
	return false
}

// orphanKeys lists stored entries whose context is not (or no longer) in
// the config — what is left behind when a context line is deleted from the
// YAML by hand (spec §4.4b). Every store the config points at is scanned,
// because contexts may live in different ones.
func orphanKeys(stores []store.Store, cfg *config.File) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, st := range stores {
		keys, err := st.List("atl:")
		if err != nil {
			continue
		}
		for _, k := range keys {
			name, ok := keyContextName(k)
			if !ok || seen[k] {
				continue
			}
			if _, exists := cfg.Contexts[name]; !exists {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// NewWhoamiCommand builds `atl auth whoami` / `atl whoami`.
func NewWhoamiCommand() *cobra.Command { return newWhoamiCommand(resolveTarget) }

func newWhoamiCommand(resolve targetResolver) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show which account the current context authenticates as",
		Long: `Ask the API who the stored credential belongs to, and print the context, the
site, the account id, the display name and the email.

Unlike ` + "`atl auth status`" + ` this makes a real request — Jira's
/rest/api/3/myself, or Bitbucket's /2.0/user on a Bitbucket-only context — so
it answers "is this credential accepted right now?" rather than "is something
stored?". Confluence v2 has no such endpoint, so a Confluence-only context has
nothing to ask.

A rejected credential is exit 4 and names the login that would replace it.`,
		Example: `  # Who am I in the current context?
  atl whoami

  # …in a specific one, as JSON
  atl whoami --context acme --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runWhoami(cmd, resolve) },
	}
}

func runWhoami(cmd *cobra.Command, resolve targetResolver) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}
	name := contextName(cmd, cfg)
	if name == "" {
		return exitcode.NewAuth(errors.New("no context is configured yet: run atl login"))
	}
	cc := cfg.Contexts[name]
	if cc == nil {
		return exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", name))
	}

	p, path := whoamiEndpoint(cc)
	if path == "" {
		return exitcode.NewError(fmt.Errorf("context %q has no product configured to ask who you are: run `%s`", name, enrolCommand(name, cc, product.Jira)))
	}
	target, err := resolve(cmd, p)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, target.BaseURL+path, nil)
	if err != nil {
		return exitcode.NewError(err)
	}
	if err := target.Auth.Apply(req); err != nil {
		// Returned untouched, never wrapped in exitcode.NewError (final
		// review X-1). Apply's failures are already classified — a failing
		// credential_exec, an expired refresh grant and an unreadable
		// keyring each carry their own code — and wrapping them puts an
		// outer *exitcode.Err in front, which exitcode.From matches first
		// (exitcode.go's From), discarding the inner exit 4. That made
		// `atl whoami` the one command that answered 1 where `atl api` and
		// `atl jira issue list` answered 4 on the identical failure, i.e.
		// it broke §3.4's own script idiom (`if [ $? -eq 4 ]; then atl
		// login; fi`) precisely on the command a script uses to *check*
		// auth. The other two Apply call sites (api.go, api/paginate.go)
		// have always returned it untouched.
		return err
	}
	resp, err := target.Client.Do(req)
	if err != nil {
		return exitcode.NewError(fmt.Errorf("asking %s who you are: %w", p, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		// The command names the context and the product it is about
		// (fix round 5, NEW-6): this one already knew both, and a bare
		// --renew would renew whatever the *current* context's first
		// provider happens to be.
		return exitcode.NewAuth(fmt.Errorf("context %q: the stored %s credential was rejected (%d): run `%s`", name, p, resp.StatusCode, renewCommand(name, p)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return exitcode.NewError(fmt.Errorf("asking %s who you are: %s answered %d", p, target.BaseURL+path, resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return exitcode.NewError(err)
	}

	info := parseWhoami(body)
	info.Context = name
	info.Site = target.Site
	info.Product = string(p)

	out := cmd.OutOrStdout()
	opts := render.DetectOptions(render.AsFile(out), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), "", "")
	if opts.UseJSON() {
		return render.JSON(out, info, opts)
	}
	fmt.Fprintf(out, "context %s", info.Context)
	if info.Site != "" {
		fmt.Fprintf(out, " · site %s", info.Site)
	}
	fmt.Fprintln(out)
	if info.DisplayName != "" {
		fmt.Fprintf(out, "%s", info.DisplayName)
		if info.Email != "" {
			fmt.Fprintf(out, " <%s>", info.Email)
		}
		fmt.Fprintln(out)
	}
	if info.AccountID != "" {
		fmt.Fprintf(out, "account id %s\n", info.AccountID)
	}
	return nil
}

type whoamiInfo struct {
	Context     string `json:"context"`
	Site        string `json:"site,omitempty"`
	Product     string `json:"product"`
	AccountID   string `json:"account_id,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
}

// whoamiEndpoint picks the product whose API can answer "who am I". Jira
// and Bitbucket have one; Confluence v2 does not, so a Confluence-only
// context has nothing to ask (spec §2.2's per-product paths).
func whoamiEndpoint(cc *config.Context) (product.Product, string) {
	configured := map[string]bool{}
	for _, p := range productsOf(cc) {
		configured[string(p)] = true
	}
	if configured[string(product.Jira)] {
		return product.Jira, "/rest/api/3/myself"
	}
	if configured[string(product.Bitbucket)] {
		return product.Bitbucket, "/2.0/user"
	}
	return "", ""
}

// parseWhoami reads the fields Jira's /rest/api/3/myself and Bitbucket's
// /2.0/user have in common under different names.
func parseWhoami(body []byte) whoamiInfo {
	var raw struct {
		AccountID    string `json:"account_id"`
		AccountIDAlt string `json:"accountId"`
		DisplayName  string `json:"display_name"`
		DisplayName2 string `json:"displayName"`
		Nickname     string `json:"nickname"`
		Email        string `json:"emailAddress"`
	}
	_ = json.Unmarshal(body, &raw)
	info := whoamiInfo{
		AccountID:   firstNonEmpty(raw.AccountIDAlt, raw.AccountID),
		DisplayName: firstNonEmpty(raw.DisplayName2, raw.DisplayName, raw.Nickname),
		Email:       raw.Email,
	}
	return info
}

// warnTokenExpiry writes the self-reported-expiry warning from §3.5. It
// warns only when a validity was actually recorded: an invented warning is
// worse than none, so a product without token_expires_at is silent.
func warnTokenExpiry(w io.Writer, ctxName string, p product.Product, pc *config.Product, now time.Time) {
	if pc == nil || pc.TokenExpiresAt == nil {
		return
	}
	left := pc.TokenExpiresAt.Sub(now)
	if left > expiryWarningWindow {
		return
	}
	if left < 0 {
		fmt.Fprintf(w, "atl: the %s API token in context %q expired on %s; run `%s`\n",
			p, ctxName, pc.TokenExpiresAt.Format("2006-01-02"), renewCommand(ctxName, p))
		return
	}
	fmt.Fprintf(w, "atl: the %s API token in context %q expires in %d days (%s); run `%s`\n",
		p, ctxName, int(left.Hours()/24), pc.TokenExpiresAt.Format("2006-01-02"), renewCommand(ctxName, p))
}

// timeNow is indirected so expiry tests do not have to wait or use dates
// relative to a moving "now".
var timeNow = time.Now

// fetchCloudID is product.FetchCloudID, indirected for the same reason
// probeCredentialKind is: the commands that call it must be testable
// without a network.
var fetchCloudID = product.FetchCloudID

// openStoreForContext opens the store cc's credentials live in, mapping
// both failure modes onto exit 1 (a store that cannot be opened is not an
// authentication verdict, spec §3.4).
func openStoreForContext(cmd *cobra.Command, cc *config.Context) (store.Store, error) {
	st, err := openStoreFor(cmd, cc)
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	return st, nil
}

// stdinIsTerminal is a var so a test can reach the interactive prompts
// without a pty. It is the same seam openStore, fetchCloudID and
// probeCredentialKind use: without it, every prompt in this package is
// unreachable from a test, and "the prompt names the host the secret goes
// to" — the property that stops `atl login --renew` on a tampered context
// from being a silent handover — could only be string-matched.
var stdinIsTerminal = func() bool { return isTerminal(os.Stdin) }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func contextSite(cc *config.Context) string {
	if cc == nil {
		return ""
	}
	return cc.Site
}

func contextEmail(cc *config.Context) string {
	if cc == nil {
		return ""
	}
	return cc.Email
}

func contextCloudID(cc *config.Context) string {
	if cc == nil {
		return ""
	}
	return cc.CloudID
}

func contextWorkspace(cc *config.Context) string {
	if cc == nil {
		return ""
	}
	return cc.BitbucketWorkspace
}

func joinProducts(ps []product.Product) string {
	if len(ps) == 0 {
		return "no products"
	}
	var names []string
	for _, p := range ps {
		names = append(names, string(p))
	}
	return strings.Join(names, ", ")
}
