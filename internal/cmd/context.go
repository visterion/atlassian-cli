package cmd

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/render"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// NewContextCommand builds `atl context`. Switching contexts is
// `atl context use`; there is deliberately no `atl auth switch` (spec
// §3.1). None of these subcommands needs a credential, so they all work on
// a machine that has never logged in (spec §4.4b).
func NewContextCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "context",
		Short: "Manage the named contexts atl talks to",
		Args:  cobra.ArbitraryArgs,
		RunE:  rejectUnknownSubcommand,
	}
	c.AddCommand(
		newContextListCommand(),
		newContextUseCommand(),
		newContextShowCommand(),
		newContextCreateCommand(),
		newContextDeleteCommand(),
		newContextRenameCommand(),
		newContextRefreshCloudIDCommand(),
		newContextSetSiteCommand(),
	)
	return c
}

type contextSummary struct {
	Name               string   `json:"name"`
	Site               string   `json:"site,omitempty"`
	CloudID            string   `json:"cloud_id,omitempty"`
	BitbucketWorkspace string   `json:"bitbucket_workspace,omitempty"`
	Email              string   `json:"email,omitempty"`
	Products           []string `json:"products"`
	Current            bool     `json:"current"`
}

func summarize(cfg *config.File, name string) contextSummary {
	cc := cfg.Contexts[name]
	s := contextSummary{Name: name, Current: cfg.CurrentContext == name, Products: []string{}}
	if cc == nil {
		return s
	}
	s.Site, s.CloudID, s.Email, s.BitbucketWorkspace = cc.Site, cc.CloudID, cc.Email, cc.BitbucketWorkspace
	for _, p := range productsOf(cc) {
		s.Products = append(s.Products, string(p))
	}
	return s
}

func sortedContextNames(cfg *config.File) []string {
	names := make([]string, 0, len(cfg.Contexts))
	for name, cc := range cfg.Contexts {
		if cc == nil {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// newContextListCommand builds `atl context list`. On a machine with no
// config at all this prints an empty list and exits 0 — it is a question
// about local state, not a request that needs a credential (spec §4.4b).
func newContextListCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List the configured contexts",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig()
			if err != nil {
				return err
			}
			// A non-nil empty slice, so JSON output is [] and not null: a
			// script doing `atl context list | jq length` must get 0 on a
			// fresh machine, not an error.
			list := []contextSummary{}
			for _, name := range sortedContextNames(cfg) {
				list = append(list, summarize(cfg, name))
			}

			out := cmd.OutOrStdout()
			opts := render.DetectOptions(render.AsFile(out), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), "", "")
			if opts.UseJSON() {
				return render.JSON(out, list, opts)
			}
			if len(list) == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "no contexts configured; run `atl login` to create one")
				return nil
			}
			rows := make([][]string, 0, len(list))
			for _, s := range list {
				marker := ""
				if s.Current {
					marker = "*"
				}
				rows = append(rows, []string{marker, s.Name, s.Site, strings.Join(s.Products, ",")})
			}
			return render.Table(out, []string{"", "NAME", "SITE", "PRODUCTS"}, rows, opts)
		},
	}
}

func newContextUseCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "use NAME",
		Short: "Make NAME the current context",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			err := withConfig(func(cfg *config.File, _ string) error {
				if _, ok := cfg.Contexts[name]; !ok {
					return exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", name))
				}
				cfg.CurrentContext = name
				return nil
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Now using context %q.\n", name)
			return nil
		},
	}
}

func newContextShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show [NAME]",
		Short: "Show one context (never its secrets)",
		Args:  cobra.MaximumNArgs(1),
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
			if _, ok := cfg.Contexts[name]; !ok {
				return exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", name))
			}
			s := summarize(cfg, name)

			out := cmd.OutOrStdout()
			opts := render.DetectOptions(render.AsFile(out), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), "", "")
			if opts.UseJSON() {
				return render.JSON(out, s, opts)
			}
			fmt.Fprintf(out, "name:                %s\n", s.Name)
			fmt.Fprintf(out, "current:             %t\n", s.Current)
			fmt.Fprintf(out, "site:                %s\n", s.Site)
			fmt.Fprintf(out, "cloud_id:            %s\n", s.CloudID)
			fmt.Fprintf(out, "bitbucket_workspace: %s\n", s.BitbucketWorkspace)
			fmt.Fprintf(out, "email:               %s\n", s.Email)
			fmt.Fprintf(out, "products:            %s\n", strings.Join(s.Products, ", "))
			return nil
		},
	}
}

// newContextCreateCommand builds `atl context create`. With --cloud-id it
// makes no network call at all, which is exactly why that flag exists: on
// a site where _edge/tenant_info does not answer (spec §4.2, V-8) this is
// the way to get a working context on a fresh machine.
func newContextCreateCommand() *cobra.Command {
	var site, email, cloudID, workspace string
	c := &cobra.Command{
		Use:   "create NAME",
		Short: "Create a context without logging in",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if !config.ValidContextName(name) {
				return exitcode.NewError(fmt.Errorf("context name %q must match [A-Za-z0-9_-]+: it forms part of the keyring key", name))
			}
			resolvedCloudID := cloudID
			if site != "" && resolvedCloudID == "" {
				client := transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: site}})
				var err error
				resolvedCloudID, err = fetchCloudID(cmd.Context(), client, "https://"+site)
				if err != nil {
					return exitcode.NewError(err)
				}
			}
			err := withConfig(func(cfg *config.File, _ string) error {
				if _, exists := cfg.Contexts[name]; exists {
					return exitcode.NewError(fmt.Errorf("context %q already exists: use atl config set or atl context rename", name))
				}
				cfg.Contexts[name] = &config.Context{
					Site:               site,
					CloudID:            resolvedCloudID,
					Email:              email,
					BitbucketWorkspace: workspace,
				}
				if cfg.CurrentContext == "" {
					cfg.CurrentContext = name
				}
				return nil
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created context %q. Run `atl login --context %s` to store a credential for it.\n", name, name)
			return nil
		},
	}
	c.Flags().StringVar(&site, "site", "", "site host, e.g. acme.atlassian.net")
	// Worded exactly as `atl login` words it (final review X-8). The three
	// flags around it already matched; --email was the one that read as a
	// different flag on the two commands that write the same config field.
	c.Flags().StringVar(&email, "email", "", emailFlagUsage)
	c.Flags().StringVar(&cloudID, "cloud-id", "", "cloud id, when the automatic lookup fails")
	c.Flags().StringVar(&workspace, "bitbucket-workspace", "", "Bitbucket workspace for this context")
	return c
}

// newContextDeleteCommand builds `atl context delete`. Deleting a context
// takes its stored credentials with it; --orphans cleans up entries whose
// context is already gone (spec §4.4b).
func newContextDeleteCommand() *cobra.Command {
	var orphans bool
	c := &cobra.Command{
		Use:   "delete [NAME]",
		Short: "Delete a context and its stored credentials",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if orphans && len(args) > 0 {
				return exitcode.NewError(errors.New("--orphans removes entries that belong to no context; it takes no context name"))
			}
			if !orphans && len(args) == 0 {
				return exitcode.NewError(errors.New("name the context to delete, or pass --orphans"))
			}
			if orphans {
				return runDeleteOrphans(cmd)
			}
			return runDeleteContext(cmd, args[0])
		},
	}
	c.Flags().BoolVar(&orphans, "orphans", false, "delete stored credentials that belong to no context")
	return c
}

func runDeleteContext(cmd *cobra.Command, name string) error {
	deleted := 0
	err := withConfigCommit(func(cfg *config.File, _ string) (configCommit, error) {
		cc := cfg.Contexts[name]
		if cc == nil {
			return configCommit{}, exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", name))
		}
		st, err := openStoreForContext(cmd, cc)
		if err != nil {
			return configCommit{}, err
		}
		keys := contextKeys(st, name, cc)
		deleted = len(keys)

		delete(cfg.Contexts, name)
		if cfg.CurrentContext == name {
			cfg.CurrentContext = ""
		}

		// The credentials go once the config that names them is gone, not
		// before: deleting first meant a lock timeout or a failed save
		// left a context in the config with no credentials — the same
		// ordering bug as the rename in review round 2 (N-2), here in
		// pre-existing code (review round 3, N-6).
		return configCommit{Commit: func() error { return deleteKeys(st, keys) }}, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Deleted context %q and %d stored credential entries.\n", name, deleted)
	return nil
}

func runDeleteOrphans(cmd *cobra.Command) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}
	// A malformed --store or an unreadable --passphrase-file is a usage
	// error, not a store to skip: the silent sweep below would otherwise
	// swallow it and report "0 orphans" for a command that never looked
	// anywhere (round 3, deferred item).
	if _, err := storeSelection(cmd, ""); err != nil {
		return exitcode.NewError(err)
	}
	// The sweep covers every store the config names *plus* the one the
	// flags and environment select, because an orphan lives by definition
	// in a store no context points at. Failures are not warned about here
	// — looking in a store nothing refers to and finding it absent is the
	// normal case — but the summary line names where the search actually
	// went, so "0 orphans" is never mistaken for an all-clear.
	scan := scanStores(cmd, allStoreModes(cfg), nil)
	keys := orphanKeys(scan.Stores, cfg)
	for _, st := range scan.Stores {
		if err := deleteKeys(st, keys); err != nil {
			return exitcode.NewError(err)
		}
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Deleted %d orphaned credential entries (%s).\n", len(keys), scan.Summary())
	for _, k := range keys {
		fmt.Fprintf(out, "    %s\n", k)
	}
	return nil
}

// newContextRenameCommand builds `atl context rename`. The context name is
// part of every keyring key (spec §4.4), so renaming only the config line
// would be a silent logout that leaves three unreachable secrets per
// product behind. The entries are copied, verified and only then deleted
// under the config lock (spec §4.4b).
func newContextRenameCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "rename OLD NEW",
		Short: "Rename a context, re-keying its stored credentials",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runContextRename(cmd, args[0], args[1])
		},
	}
}

func runContextRename(cmd *cobra.Command, oldName, newName string) error {
	if !config.ValidContextName(newName) {
		return exitcode.NewError(fmt.Errorf("context name %q must match [A-Za-z0-9_-]+: it forms part of the keyring key", newName))
	}
	if oldName == newName {
		return exitcode.NewError(errors.New("the old and new context names are the same"))
	}

	copied := 0
	err := withConfigCommit(func(cfg *config.File, _ string) (configCommit, error) {
		cc := cfg.Contexts[oldName]
		if cc == nil {
			return configCommit{}, exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", oldName))
		}
		if _, exists := cfg.Contexts[newName]; exists {
			return configCommit{}, exitcode.NewError(fmt.Errorf("context %q already exists", newName))
		}
		// The store is opened inside the lock because which store to open
		// is itself read from the context (spec §4.2's `store` field).
		st, err := openStoreForContext(cmd, cc)
		if err != nil {
			return configCommit{}, err
		}

		// Copy and verify under the §4.6 lock (§4.4b). If a copy or a
		// verification fails halfway, the already-copied entries are
		// removed again so the old name stays the single complete truth.
		var written, stale []string
		for _, oldKey := range contextKeys(st, oldName, cc) {
			value, err := st.Get(oldKey)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				rollbackCopies(st, written)
				return configCommit{}, exitcode.NewError(fmt.Errorf("reading %s: %w", oldKey, err))
			}
			newKey := strings.Replace(oldKey, contextPrefix(oldName), contextPrefix(newName), 1)
			if err := st.Set(newKey, value); err != nil {
				rollbackCopies(st, written)
				return configCommit{}, exitcode.NewError(fmt.Errorf("writing %s: %w", newKey, err))
			}
			// Verify: a store that accepted the write but did not keep it
			// would otherwise turn the delete below into data loss.
			if got, err := st.Get(newKey); err != nil || got != value {
				rollbackCopies(st, append(written, newKey))
				return configCommit{}, exitcode.NewError(fmt.Errorf("verifying %s after copying it: the store did not return what was written", newKey))
			}
			written = append(written, newKey)
			stale = append(stale, oldKey)
		}
		copied = len(written)

		cfg.Contexts[newName] = cc
		delete(cfg.Contexts, oldName)
		if cfg.CurrentContext == oldName {
			cfg.CurrentContext = newName
		}

		// Deleting the originals is the commit step: it runs after the
		// config naming the new context is on disk, still under the lock.
		// The copies are verified by then, so a failure here leaves
		// reachable credentials plus recoverable leftovers that
		// `atl auth status` reports as orphans — whereas deleting before
		// the save could strand the whole context (N-2).
		return configCommit{
			Commit: func() error {
				if err := deleteKeys(st, stale); err != nil {
					// Not an error exit: the rename itself is done and the
					// credentials are reachable under the new name. A
					// script must not see failure for an operation that
					// worked; the leftovers are orphans, which
					// `atl auth status` already reports.
					fmt.Fprintf(cmd.ErrOrStderr(), "atl: the rename succeeded, but the old entries could not be removed: %v\nThey show up in `atl auth status` and can be removed with `atl context delete --orphans`\n", err)
				}
				return nil
			},
			// A failed save leaves the config naming the old context, so
			// the copies made under the new name are pure litter: remove
			// them and the store is exactly as the rename found it.
			Rollback: func() { rollbackCopies(st, written) },
		}, nil
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Renamed context %q to %q and re-keyed %d stored credential entries.\n", oldName, newName, copied)
	return nil
}

// rollbackCopies removes entries written by a rename that then failed, so a
// partial copy never leaves a second set of secrets lying around under a
// name the config does not know about.
func rollbackCopies(st store.Store, keys []string) {
	for _, k := range keys {
		_ = st.Delete(k)
	}
}

// newContextSetSiteCommand builds `atl context set-site`, the one writer of
// a context's site host (final review C-1).
//
// `atl config set contexts.<n>.site` used to be that writer, and it made
// two supported edits enough to hand the stored credential to any host the
// caller named. The site is not a preference: it is what the credential was
// issued for, recorded next to the credential itself (store.KindSiteBinding),
// and moving it means re-establishing that. So this command
//
//  1. says, out loud, that the credential is about to be sent to the new
//     host, and refuses to continue without a confirmed answer — a prompt at
//     a terminal, --yes anywhere else;
//  2. resolves the new host's cloud id from its own /_edge/tenant_info
//     (spec §4.2), which no credential is needed for;
//  3. re-runs the §4.3 probe for every product whose credential is an API
//     token, against the new host, and records the answer as token_base;
//  4. only then writes the site and re-binds the credentials to it.
//
// A context with nothing to send — no stored credential and no
// credential_exec — skips 1 and 3: there is no credential to endanger and
// none to probe with, which is what keeps `atl context create` followed by
// `set-site` usable on a fresh machine.
//
// The honest limit, in §4.7's sense: an agent that can run commands can run
// this one too, --yes included. What it can no longer do is redirect the
// credential with an edit that looks like configuration and asks nothing.
func newContextSetSiteCommand() *cobra.Command {
	var yes bool
	c := &cobra.Command{
		Use:   "set-site [NAME] HOST",
		Short: "Point a context at a different site host, re-verifying its credentials",
		Long: "Point a context at a different site host.\n\n" +
			"The site is what a credential was issued for, so changing it re-runs\n" +
			"the credential probe against the new host and re-binds the stored\n" +
			"credentials to it. That means sending them there, which is why this\n" +
			"asks first (or needs --yes). This is the supported way to move a\n" +
			"context onto an Atlassian custom domain.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			arg, host := "", args[0]
			if len(args) == 2 {
				arg, host = args[0], args[1]
			}
			return runContextSetSite(cmd, arg, host, yes)
		},
	}
	c.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt (required when there is no terminal)")
	return c
}

func runContextSetSite(cmd *cobra.Command, arg, host string, yes bool) error {
	if strings.TrimSpace(host) == "" {
		return exitcode.NewError(errors.New("name the site host to point the context at, e.g. acme.atlassian.net"))
	}
	if strings.Contains(host, "/") {
		// A URL rather than a host would silently produce a base of
		// https://https://… and an allowlist entry matching nothing.
		return exitcode.NewError(fmt.Errorf("%q is a URL, not a site host: pass just the host, e.g. acme.atlassian.net", host))
	}
	cfg, _, err := loadConfig()
	if err != nil {
		return err
	}
	name, err := resolveContextName(arg, contextName(cmd, cfg), cfg)
	if err != nil {
		return err
	}
	cc := cfg.Contexts[name]
	if cc == nil {
		return exitcode.NewError(fmt.Errorf("unknown context %q: run atl context list", name))
	}
	if siteBindingValue(cc.Site) == siteBindingValue(host) {
		return exitcode.NewError(fmt.Errorf("context %q already uses site %s", name, host))
	}

	st, err := openStoreForContext(cmd, cc)
	if err != nil {
		return err
	}
	// Which products actually have a credential that would travel to the
	// new host. Everything below — the confirmation, the probe, the
	// re-binding — is about exactly this list.
	var bound []product.Product
	for _, p := range productsOf(cc) {
		if hasCredentialSource(st, name, cc, p) {
			bound = append(bound, p)
		}
	}

	if len(bound) > 0 {
		if err := confirmSetSite(cmd, name, host, bound, yes); err != nil {
			return err
		}
	}

	client := transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: host}})
	cloudID, err := fetchCloudID(cmd.Context(), client, "https://"+host)
	if err != nil {
		return exitcode.NewError(err)
	}

	// The probe runs against the new host with the credential the context
	// holds *now*, which is why the config is still untouched at this
	// point: authenticatorFor checks the credential's binding against the
	// current site, and it has to pass.
	bases := map[product.Product]string{}
	for _, p := range bound {
		if productConfig(cc, p).CredentialKind != kindAPIToken && productConfig(cc, p).CredentialKind != "" {
			// An OAuth grant resolves against the gateway whatever the site
			// is (spec §2.2), so there is no token_base to probe. It is
			// still re-bound below: the site decides which hosts the
			// transport allowlist accepts.
			continue
		}
		a, err := authenticatorForRebind(cmd, name, cc, p)
		if err != nil {
			return err
		}
		base, err := probeTokenBase(cmd, client, p, host, cloudID, a)
		if err != nil {
			return err
		}
		bases[p] = base
	}

	err = withConfigCommit(func(cfg *config.File, _ string) (configCommit, error) {
		cc := cfg.Contexts[name]
		if cc == nil {
			return configCommit{}, exitcode.NewError(fmt.Errorf("context %q disappeared while it was being updated", name))
		}
		cc.Site = host
		cc.CloudID = cloudID
		for p, base := range bases {
			pc := cc.Products[string(p)]
			if pc == nil {
				continue
			}
			pc.TokenBase = base
		}
		// The bindings are rewritten only once the config naming the new
		// site is on disk, still under the §4.6 lock. The other order would
		// leave bindings pointing at a site the config does not have, and
		// every credential of the context refused, if the save failed.
		return configCommit{Commit: func() error {
			for _, p := range bound {
				if err := st.Set(siteBindingKey(name, cc, p), siteBindingValue(host)); err != nil {
					return exitcode.NewError(fmt.Errorf("context %q now uses site %s, but the %s credential could not be re-bound to it (%w); it will be refused until you run `atl context set-site %s %s` again or `%s`", name, host, p, err, name, host, renewCommand(name, p)))
				}
			}
			return nil
		}}, nil
	})
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Context %q now uses site %s (cloud id %s).\n", name, host, cloudID)
	if len(bound) > 0 {
		fmt.Fprintf(out, "Re-verified and re-bound the stored credentials for %s.\n", joinProducts(bound))
	} else {
		fmt.Fprintln(out, "No credential is stored for this context, so nothing was verified or re-bound.")
	}
	return nil
}

// hasCredentialSource reports whether using product p of this context would
// actually put a credential on the wire: one in the store, or a
// credential_exec that would produce one on demand (spec §4.3).
func hasCredentialSource(st store.Store, name string, cc *config.Context, p product.Product) bool {
	if cc.CredentialExec != nil {
		return true
	}
	_, err := st.Get(credentialKeyFor(name, cc, p, store.KindRefresh))
	return err == nil
}

// confirmSetSite makes the consequence explicit before anything is sent.
// Without a terminal the only way through is --yes, so a script or an agent
// has to state the intent in the command line rather than inherit it from a
// config edit nobody looked at.
func confirmSetSite(cmd *cobra.Command, name, host string, bound []product.Product, yes bool) error {
	warning := fmt.Sprintf("This sends the %s credential of context %q to %s to verify it there.", joinProducts(bound), name, host)
	if yes {
		fmt.Fprintln(cmd.ErrOrStderr(), "atl: "+warning)
		return nil
	}
	if !stdinIsTerminal() {
		return exitcode.NewError(fmt.Errorf("%s Re-run with --yes if that is what you want", warning))
	}
	fmt.Fprintln(cmd.ErrOrStderr(), "atl: "+warning)
	answer, err := promptFor(cmd, "Continue? [y/N]: ")
	if err != nil {
		return err
	}
	if answer != "y" && answer != "Y" && !strings.EqualFold(answer, "yes") {
		return exitcode.NewCancel(errors.New("cancelled; the context still uses its previous site"))
	}
	return nil
}

// newContextRefreshCloudIDCommand builds `atl context refresh-cloudid`,
// the command §6 points at when the gateway answers 404 for a stale cloud
// id.
func newContextRefreshCloudIDCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "refresh-cloudid [NAME]",
		Short: "Look the cloud id up again and store it",
		Args:  cobra.MaximumNArgs(1),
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
			if cc.Site == "" {
				return exitcode.NewError(fmt.Errorf("context %q has no site host, so there is no tenant to look up", name))
			}
			client := transport.New(transport.Options{Allowlist: transport.Allowlist{SiteHost: cc.Site}})
			cloudID, err := fetchCloudID(cmd.Context(), client, "https://"+cc.Site)
			if err != nil {
				return exitcode.NewError(err)
			}
			err = withConfig(func(cfg *config.File, _ string) error {
				cc := cfg.Contexts[name]
				if cc == nil {
					return exitcode.NewError(fmt.Errorf("context %q disappeared while it was being updated", name))
				}
				cc.CloudID = cloudID
				return nil
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Context %q now uses cloud id %s.\n", name, cloudID)
			return nil
		},
	}
}
