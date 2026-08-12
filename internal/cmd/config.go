package cmd

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/render"
)

// NewConfigCommand builds `atl config`. Like `atl context`, it works on
// the config file itself and therefore needs no credential (spec §4.4b).
//
// Writes go through config.File.Save, which preserves keys written by a
// newer atl (spec §4.2) — `atl config set` must never be the reason a
// field disappears from someone else's config.
func NewConfigCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "config",
		Short: "Read and write atl's configuration",
		Long: "Read and write atl's configuration.\n\n" +
			"Keys are dotted paths:\n" +
			"  current-context\n" +
			"  contexts.<name>.{site,cloud_id,bitbucket_workspace,email,store}\n" +
			"  contexts.<name>.products.<product>.{credential_kind,token_base,token_expires_at}\n\n" +
			"Credentials are never part of the config and cannot be read or written here.",
		Args: cobra.ArbitraryArgs,
		RunE: rejectUnknownSubcommand,
	}
	c.AddCommand(
		newConfigGetCommand(),
		newConfigSetCommand(),
		newConfigUnsetCommand(),
		newConfigListCommand(),
	)
	return c
}

// keyRef is a parsed dotted config key.
type keyRef struct {
	currentContext bool
	context        string
	product        string
	field          string
}

var (
	contextFields = []string{"site", "cloud_id", "bitbucket_workspace", "email", "store"}
	productFields = []string{"credential_kind", "token_base", "token_expires_at"}
)

func parseConfigKey(key string) (keyRef, error) {
	parts := strings.Split(key, ".")
	switch {
	case key == "current-context":
		return keyRef{currentContext: true}, nil
	case len(parts) == 3 && parts[0] == "contexts" && contains(contextFields, parts[2]):
		return keyRef{context: parts[1], field: parts[2]}, nil
	case len(parts) == 5 && parts[0] == "contexts" && parts[2] == "products" && contains(productFields, parts[4]):
		return keyRef{context: parts[1], product: parts[3], field: parts[4]}, nil
	}
	return keyRef{}, exitcode.NewError(fmt.Errorf("unknown config key %q: run `atl config list` to see the keys atl understands", key))
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// readKey returns the current value of ref and whether the path exists at
// all. A missing context is distinguishable from an empty field, so
// `atl config get` can say which of the two it is.
func readKey(cfg *config.File, ref keyRef) (string, bool) {
	if ref.currentContext {
		return cfg.CurrentContext, true
	}
	cc := cfg.Contexts[ref.context]
	if cc == nil {
		return "", false
	}
	if ref.product == "" {
		switch ref.field {
		case "site":
			return cc.Site, true
		case "cloud_id":
			return cc.CloudID, true
		case "bitbucket_workspace":
			return cc.BitbucketWorkspace, true
		case "email":
			return cc.Email, true
		case "store":
			return cc.Store, true
		}
		return "", false
	}
	pc := cc.Products[ref.product]
	if pc == nil {
		return "", false
	}
	switch ref.field {
	case "credential_kind":
		return pc.CredentialKind, true
	case "token_base":
		return pc.TokenBase, true
	case "token_expires_at":
		if pc.TokenExpiresAt == nil {
			return "", true
		}
		return pc.TokenExpiresAt.Format("2006-01-02"), true
	}
	return "", false
}

// writeKey sets ref to value, or clears it when value is empty. It refuses
// to invent a context: a typo'd name would otherwise silently create a
// second, half-configured context rather than reporting the typo.
func writeKey(cfg *config.File, ref keyRef, value string) error {
	if ref.currentContext {
		if value != "" {
			if _, ok := cfg.Contexts[value]; !ok {
				return exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", value))
			}
		}
		cfg.CurrentContext = value
		return nil
	}
	cc := cfg.Contexts[ref.context]
	if cc == nil {
		return exitcode.NewError(fmt.Errorf("unknown context %q: create it with `atl context create %s`", ref.context, ref.context))
	}
	if ref.product == "" {
		switch ref.field {
		case "site":
			cc.Site = value
		case "cloud_id":
			cc.CloudID = value
		case "bitbucket_workspace":
			cc.BitbucketWorkspace = value
		case "email":
			cc.Email = value
		case "store":
			if err := validateStoreMode(value); err != nil {
				return exitcode.NewError(err)
			}
			cc.Store = value
		}
		return nil
	}
	if _, err := parseProduct(ref.product); err != nil {
		return err
	}
	if cc.Products == nil {
		cc.Products = map[string]*config.Product{}
	}
	pc := cc.Products[ref.product]
	if pc == nil {
		pc = &config.Product{}
		cc.Products[ref.product] = pc
	}
	switch ref.field {
	case "credential_kind":
		if value == "exec" {
			return exitcode.NewError(fmt.Errorf("credential_kind %q is not valid: exec is a token source, not a kind — set credential_kind to %s or %s as usual, and configure credential_exec on the context to source its token from a command instead of the store", value, kindAPIToken, kindAtlassianOAuth))
		}
		if value != "" && !contains([]string{kindAPIToken, kindAtlassianOAuth, kindBitbucketOAuth}, value) {
			return exitcode.NewError(fmt.Errorf("credential_kind %q is not one of %s, %s, %s", value, kindAPIToken, kindAtlassianOAuth, kindBitbucketOAuth))
		}
		// The two OAuth kinds are two different systems (spec §2.1) and
		// each authenticates only its own products: Atlassian 3LO never
		// authenticates against Bitbucket, and a Bitbucket consumer never
		// against a site. Accepting the wrong pairing here is not a
		// harmless typo (fix round 5, NEW-3): since round 4 the renew
		// routing reads credential_kind, so `credential_kind:
		// bitbucket-oauth` on jira sends `atl login --renew --product jira
		// --client-secret-stdin` into the Bitbucket flow, which ignores
		// --product entirely and posts that secret to bitbucket.org as
		// HTTP Basic auth — round 2's cross-provider disclosure, reached
		// through the config instead of the flags.
		if err := checkKindForProduct(ref.product, value); err != nil {
			return exitcode.NewError(err)
		}
		pc.CredentialKind = value
	case "token_base":
		if value != "" && value != tokenBaseSite && value != tokenBaseGateway {
			return exitcode.NewError(fmt.Errorf("token_base %q is not %q or %q", value, tokenBaseSite, tokenBaseGateway))
		}
		pc.TokenBase = value
	case "token_expires_at":
		if value == "" {
			pc.TokenExpiresAt = nil
			return nil
		}
		t, err := parseDate(value)
		if err != nil {
			return exitcode.NewError(err)
		}
		pc.TokenExpiresAt = &t
	}
	return nil
}

// checkKindForProduct rejects a credential kind the named product cannot
// have. Only the OAuth kinds are product-specific: an API token works for
// all three products (§2.2), Bitbucket OAuth authenticates Bitbucket alone,
// and Atlassian 3LO everything except Bitbucket.
func checkKindForProduct(prod, kind string) error {
	switch kind {
	case kindBitbucketOAuth:
		if prod != string(product.Bitbucket) {
			return fmt.Errorf("credential_kind %s is Bitbucket's own OAuth system and does not authenticate %s: use %s or %s", kindBitbucketOAuth, prod, kindAPIToken, kindAtlassianOAuth)
		}
	case kindAtlassianOAuth:
		if prod == string(product.Bitbucket) {
			return fmt.Errorf("credential_kind %s is Atlassian 3LO, which does not authenticate bitbucket at all: use %s, or %s for a Bitbucket OAuth consumer", kindAtlassianOAuth, kindAPIToken, kindBitbucketOAuth)
		}
	}
	return nil
}

func parseDate(value string) (time.Time, error) {
	if t, err := time.Parse("2006-01-02", value); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not a date (2006-01-02) or an RFC 3339 timestamp", value)
	}
	return t.UTC(), nil
}

func newConfigGetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get KEY",
		Short: "Print one configuration value",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref, err := parseConfigKey(args[0])
			if err != nil {
				return err
			}
			cfg, _, err := loadConfig()
			if err != nil {
				return err
			}
			value, ok := readKey(cfg, ref)
			if !ok {
				return exitcode.NewError(fmt.Errorf("%s is not set", args[0]))
			}
			fmt.Fprintln(cmd.OutOrStdout(), value)
			return nil
		},
	}
}

func newConfigSetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "set KEY VALUE",
		Short: "Set one configuration value",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref, err := parseConfigKey(args[0])
			if err != nil {
				return err
			}
			return withConfig(func(cfg *config.File, _ string) error {
				return writeKey(cfg, ref, args[1])
			})
		},
	}
}

func newConfigUnsetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "unset KEY",
		Short: "Clear one configuration value",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref, err := parseConfigKey(args[0])
			if err != nil {
				return err
			}
			return withConfig(func(cfg *config.File, _ string) error {
				return writeKey(cfg, ref, "")
			})
		},
	}
}

func newConfigListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List every configuration key atl understands and its value",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig()
			if err != nil {
				return err
			}
			values := map[string]string{"current-context": cfg.CurrentContext}
			for _, name := range sortedContextNames(cfg) {
				cc := cfg.Contexts[name]
				for _, field := range contextFields {
					v, _ := readKey(cfg, keyRef{context: name, field: field})
					values[fmt.Sprintf("contexts.%s.%s", name, field)] = v
				}
				for _, p := range productsOf(cc) {
					for _, field := range productFields {
						v, _ := readKey(cfg, keyRef{context: name, product: string(p), field: field})
						values[fmt.Sprintf("contexts.%s.products.%s.%s", name, p, field)] = v
					}
				}
			}

			out := cmd.OutOrStdout()
			opts := render.DetectOptions(render.AsFile(out), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), "", "")
			if opts.UseJSON() {
				return render.JSON(out, values, opts)
			}
			keys := make([]string, 0, len(values))
			for k := range values {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(out, "%s=%s\n", k, values[k])
			}
			return nil
		},
	}
}
