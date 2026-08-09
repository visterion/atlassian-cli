package cmd

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/ufelmann/atlassian-cli/internal/auth"
	"github.com/ufelmann/atlassian-cli/internal/auth/store"
	"github.com/ufelmann/atlassian-cli/internal/config"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/product"
	"github.com/ufelmann/atlassian-cli/internal/transport"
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
}

// targetResolver is the seam that lets a test drive a command against an
// httptest server without a config file, a keyring or a network.
type targetResolver func(cmd *cobra.Command, p product.Product) (*apiTarget, error)

// resolveTarget binds a product to the current context (spec §4.2). The
// precedence is --context > ATL_CONTEXT > current-context, and it is the
// same regardless of which of the three the name came from.
//
// This is the minimum needed to make `atl api` work; `atl login` and the
// `atl context` family (which own creating and editing what is read here)
// land in the next task.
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
	// §4.2 exists to prevent.
	if envSite := os.Getenv("ATL_SITE"); envSite != "" && ctx.Site != "" && envSite != ctx.Site {
		return nil, exitcode.NewError(fmt.Errorf("ATL_SITE is %q but context %q uses site %q: refusing to guess which one you meant", envSite, name, ctx.Site))
	}

	client := transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: ctx.Site}})

	authenticator, err := authenticatorFor(name, ctx, p)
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
		ContextName: name,
		Site:        ctx.Site,
		BaseURL:     base,
		Client:      client,
		Auth:        authenticator,
		Allowlist:   transport.Allowlist{SiteHost: ctx.Site},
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
const (
	kindAPIToken       = "api-token"
	kindAtlassianOAuth = "atlassian-oauth"
	kindBitbucketOAuth = "bitbucket-oauth"
	kindExec           = "exec"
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
func baseKind(ctx context.Context, client *http.Client, name string, cc *config.Context, p product.Product, a auth.Authenticator) (product.CredentialKind, error) {
	pc := productConfig(cc, p)
	switch pc.CredentialKind {
	case kindAtlassianOAuth:
		return product.KindAtlassianOAuth, nil
	case kindBitbucketOAuth:
		return product.KindBitbucketOAuth, nil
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
func authenticatorFor(name string, ctx *config.Context, p product.Product) (auth.Authenticator, error) {
	switch kind := productConfig(ctx, p).CredentialKind; kind {
	case "", kindAPIToken:
		// The only mechanism this build can apply.
	case kindAtlassianOAuth, kindBitbucketOAuth, kindExec:
		return nil, exitcode.NewError(fmt.Errorf("context %q uses %s for %s, which this build cannot apply yet: use an API token for now", name, kind, p))
	default:
		return nil, exitcode.NewError(fmt.Errorf("context %q: unknown credential_kind %q for %s: expected %q, %q, %q or %q", name, kind, p, kindAPIToken, kindAtlassianOAuth, kindBitbucketOAuth, kindExec))
	}

	token := os.Getenv("ATL_" + strings.ToUpper(string(p)) + "_TOKEN")
	if token == "" {
		token = os.Getenv("ATL_TOKEN")
	}
	if token == "" {
		var err error
		token, err = tokenFromStore(name, p)
		if err != nil {
			return nil, err
		}
	}
	if ctx.Email == "" {
		return nil, exitcode.NewAuth(fmt.Errorf("context %q has no email, which an API token needs as its Basic-auth user: run atl login", name))
	}
	return auth.NewAPIToken(ctx.Email, token), nil
}

func tokenFromStore(name string, p product.Product) (string, error) {
	sel := store.Selection{
		Mode:       os.Getenv("ATL_STORE"),
		Path:       os.Getenv("ATL_STORE_FILE"),
		Passphrase: []byte(os.Getenv("ATL_STORE_PASSPHRASE")),
	}
	st, err := store.Open(sel)
	if err != nil {
		return "", exitcode.NewError(err)
	}
	token, err := st.Get(store.Key(name, string(p), store.KindRefresh))
	if err != nil {
		return "", exitcode.NewAuth(fmt.Errorf("no %s credential stored for context %q: run atl login", p, name))
	}
	return token, nil
}
