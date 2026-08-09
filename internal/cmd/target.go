package cmd

import (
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

	kind := credentialKind(ctx, p)
	base, err := product.BaseURL(p, kind, ctx.Site, ctx.CloudID)
	if err != nil {
		return nil, exitcode.NewError(err)
	}

	authenticator, err := authenticatorFor(name, ctx, p, kind)
	if err != nil {
		return nil, err
	}

	return &apiTarget{
		ContextName: name,
		Site:        ctx.Site,
		BaseURL:     base,
		Client:      transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: ctx.Site}}),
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

// credentialKind reads the per-product credential kind. A context may serve
// Jira over 3LO and Bitbucket over an API token (spec §4.2), so this is
// never a per-context decision. An unset or generic "api-token" is resolved
// the way the probe would: against the site if there is one, against the
// gateway otherwise.
func credentialKind(ctx *config.Context, p product.Product) product.CredentialKind {
	raw := ""
	if ctx.Products != nil {
		if pc, ok := ctx.Products[string(p)]; ok && pc != nil {
			raw = pc.CredentialKind
		}
	}
	switch product.CredentialKind(raw) {
	case product.KindClassicToken, product.KindScopedToken, product.KindAtlassianOAuth, product.KindBitbucketOAuth:
		return product.CredentialKind(raw)
	}
	if p == product.Bitbucket || ctx.Site != "" {
		return product.KindClassicToken
	}
	return product.KindScopedToken
}

// authenticatorFor builds the Authorization applier. An environment token
// binds to the resolved context and its site only (spec §4.2); it is read
// before the store so CI does not need a keyring.
func authenticatorFor(name string, ctx *config.Context, p product.Product, kind product.CredentialKind) (auth.Authenticator, error) {
	switch kind {
	case product.KindAtlassianOAuth, product.KindBitbucketOAuth:
		return nil, exitcode.NewError(fmt.Errorf("context %q uses %s for %s, which this build cannot apply yet: use an API token for now", name, kind, p))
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
