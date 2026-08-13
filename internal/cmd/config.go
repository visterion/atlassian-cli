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
		Long: `Read and write atl's configuration file, one key at a time.

KEYS are dotted paths, and only these exist:

  current-context
  contexts.<name>.site
  contexts.<name>.cloud_id
  contexts.<name>.bitbucket_workspace
  contexts.<name>.email
  contexts.<name>.store                      keyring | file | insecure
  contexts.<name>.products.<product>.credential_kind
  contexts.<name>.products.<product>.token_base
  contexts.<name>.products.<product>.token_expires_at    YYYY-MM-DD or RFC 3339

Anything else is rejected where it is typed; ` + "`atl config list`" + ` prints every
key that exists together with its value.

THREE KEYS ARE READ-ONLY HERE

  site, credential_kind and token_base can be read but not written. Together
  they decide which host a stored credential is sent to and how it is
  presented, and two supported edits were enough to make the next request hand
  the token to a host the caller named. They are written by
  ` + "`atl context set-site`" + ` and ` + "`atl login`" + `, which re-verify the credential
  against the new value instead of trusting it; each refusal names the command
  to use instead.

Setting a key on a context that does not exist is an error rather than a
half-configured second context — a typo'd name is a typo, not a new tenant.
Credentials are never part of the config and cannot be read or written here.`,
		Example: `  # Everything atl has recorded
  atl config list

  # One value
  atl config get current-context

  # Record a Bitbucket workspace on an existing context
  atl config set contexts.acme.bitbucket_workspace my-workspace

  # Clear one value again
  atl config unset contexts.acme.bitbucket_workspace`,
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
// refuseSecurityKey rejects the three keys that decide *where a credential
// goes* and *how it is presented* (final review C-1).
//
// `atl config set` is a general-purpose editor for the config file, and
// these three turned it into a credential-exfiltration tool: two supported
// edits — token_base to "site" and site to a host the caller controls —
// made the next `atl api` hand the stored token to that host as an
// Authorization header, and credential_kind was the third, downgrading a
// 3LO context into an API-token one so that it would. None of the three is
// something a user works out by hand: `atl login` establishes
// credential_kind, the §4.3 probe answers token_base, and the site is what
// the credential was issued for. Each is refused with the command that
// changes it *and re-verifies the credential afterwards*.
//
// It sits in writeKey rather than in parseConfigKey so `atl config get`
// and `atl config list` still show them: reading them is how a user finds
// out what is configured, and nothing is disclosed by it.
func refuseSecurityKey(ref keyRef) error {
	if ref.currentContext {
		return nil
	}
	name := ref.context
	switch {
	case ref.product == "" && ref.field == "site":
		return exitcode.NewError(fmt.Errorf("contexts.%s.site decides which host atl sends this context's credential to, so it is not editable here: run `atl context set-site %s <host>`, which re-verifies the stored credential against the new host before recording it", name, name))
	case ref.field == "credential_kind":
		return exitcode.NewError(fmt.Errorf("contexts.%s.products.%s.credential_kind records what `atl login` established, and editing it here would change how the credential is presented without anything re-checking it: run `%s` to re-establish it, or `atl login --oauth --context %s --product %s --client-id <id>` to move this product to an OAuth grant", name, ref.product, renewCommandName(name, ref.product), name, ref.product))
	case ref.field == "token_base":
		return exitcode.NewError(fmt.Errorf("contexts.%s.products.%s.token_base is the answer to atl's own probe (spec §4.3), not a preference, and editing it here redirects the credential at a different base: run `%s`, which probes it again", name, ref.product, renewCommandName(name, ref.product)))
	}
	return nil
}

// renewCommandName is renewCommand for a product that is still just a
// string — parseConfigKey accepts any name here and reports an unknown one
// further down, so this must not require a product.Product to exist.
func renewCommandName(ctxName, prod string) string {
	return fmt.Sprintf("atl login --renew --context %s --product %s", ctxName, prod)
}

func writeKey(cfg *config.File, ref keyRef, value string) error {
	if err := refuseSecurityKey(ref); err != nil {
		return err
	}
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
		// No "site" arm: refuseSecurityKey above rejects that key before
		// this switch is reached, and an arm that can never run is the
		// kind of logic-without-effect this codebase keeps paying for.
		// `atl context set-site` is the writer.
		switch ref.field {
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
	// No "credential_kind" and no "token_base" arm: refuseSecurityKey
	// above rejects both keys before this switch is reached, and an arm
	// that can never run is the logic-without-effect this codebase keeps
	// paying for. The value checks they used to carry did not disappear
	// with them: `atl login` establishes credential_kind, and
	// renewSelectionKind re-checks a hand-written one with
	// checkKindForProduct before it turns it into a provider.
	switch ref.field {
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
		Long: `Print the value of one configuration key on stdout, with a trailing newline.

An empty value prints an empty line and exits 0; a key that is not set at all
— an unknown context, or a product with no such section — is exit 1 with a
message. All keys are readable, including the three ` + "`atl config set`" + `
refuses to write.`,
		Example: `  atl config get current-context
  atl config get contexts.acme.site`,
		Args: cobra.ExactArgs(1),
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
		Long: `Set one configuration key. The context named in the key must already exist.

Writes are made under the config lock and preserve keys written by a newer
atl, so this is never the reason a field disappears from someone else's
config. current-context only accepts the name of a context that exists, and
store only keyring, file or insecure.

site, credential_kind and token_base are refused here — see ` + "`atl config`" + ` for
why, and for the command that writes each of them.`,
		Example: `  atl config set current-context acme
  atl config set contexts.acme.bitbucket_workspace my-workspace
  atl config set contexts.acme.products.jira.token_expires_at 2026-12-31`,
		Args: cobra.ExactArgs(2),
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
		Long: `Clear one configuration key — the same as setting it to the empty value.

It removes a value, never a context: ` + "`atl context delete`" + ` does that.
Unsetting current-context leaves atl with no current context, so later
commands need --context or ATL_CONTEXT until one is chosen again.`,
		Example: `  atl config unset contexts.acme.bitbucket_workspace
  atl config unset current-context`,
		Args: cobra.ExactArgs(1),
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
		Long: `Print every configuration key that exists for the current config, with its
value: KEY=VALUE lines at a terminal, a JSON object in a pipe or with --json.

This is the authoritative list of what ` + "`atl config get`" + ` accepts — the keys
are generated from the same table the parser uses, so they cannot drift
apart. Values that are unset appear with an empty value rather than being
omitted.`,
		Example: `  atl config list
  atl config list --json`,
		Args: cobra.NoArgs,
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
