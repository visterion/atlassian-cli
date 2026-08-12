package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// noSiteBinding is the binding value of a context that has no site at all —
// a pure Bitbucket context (spec §4.2). It is written rather than left
// empty so that "issued for no site" and "no binding was ever recorded" stay
// distinguishable: the second one is what a tampered store looks like, and
// it is refused.
const noSiteBinding = "-"

// siteBindingValue is the recorded form of a site host. Case and a trailing
// root dot are the only variations normalised away; anything else — a
// different port, a homograph label, a punycode spelling of the same name —
// deliberately compares as a *different* site and is refused, because
// failing closed on an unfamiliar spelling costs one `atl context set-site`
// and the alternative costs the credential.
func siteBindingValue(site string) string {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(site), "."))
	if s == "" {
		return noSiteBinding
	}
	return s
}

// siteBindingKey names the store entry recording which site the credential
// for product p of context name was issued for. It is derived exactly like
// the credential's own key (credentialKeyFor), so the binding and the
// credential it vouches for always live in the same key family: a config
// edit that changes which family is read — credential_kind: atlassian-oauth
// downgraded to api-token — moves the credential lookup and the binding
// lookup together, and lands on a key pair that does not exist rather than
// on a credential with no binding.
func siteBindingKey(name string, cc *config.Context, p product.Product) string {
	return credentialKeyFor(name, cc, p, store.KindSiteBinding)
}

// verifySiteBinding refuses to use a credential that was issued for a
// different site than the context now names (final review C-1).
//
// This is the half of the C-1 fix that survives a hand-edited config.yml.
// `atl config set` refusing the security-relevant keys (config.go's
// refuseSecurityKey) closes the supported door; the file is documented as
// hand-editable (spec §4.2), so the credential itself has to carry the
// answer to "which host was I issued for?" — and it carries it in the
// credential store, next to the credential, out of reach of an editor.
//
// required distinguishes the two classes of caller:
//
//   - true for every path that reads the credential *out of the store*
//     (tokenFromStore, newAtlassianOAuth, newBitbucketOAuth): a stored
//     credential with no binding beside it is refused, because that is what
//     a store someone has been fiddling with looks like. Every `atl login`
//     writes one.
//   - false for the two sources that never touch the store — ATL_TOKEN and
//     credential_exec. There is nothing to write a binding next to, so a
//     recorded one is honoured when this context has ever logged in and its
//     store can be read, and its absence is not an error. See
//     checkRecordedSiteBinding.
func verifySiteBinding(st store.Store, name string, cc *config.Context, p product.Product, required bool) error {
	key := siteBindingKey(name, cc, p)
	recorded, err := st.Get(key)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if !required {
			return nil
		}
		// Deliberately does not claim a credential is stored: this check runs
		// *before* the credential read, so an empty store reaches this line
		// too and the old wording ("has a stored credential but no record of
		// the site") asserted something unverified. The refusal and the exit
		// code are right either way — only the sentence was wrong.
		return exitcode.NewAuth(fmt.Errorf("context %q has no record of which site its %s credential was issued for, so atl cannot tell whether %s is that site: run `%s`",
			name, p, boundSiteLabel(cc.Site), renewCommand(name, p)))
	case err != nil:
		// Reading the store failed for some other reason. Refusing is the
		// only safe answer: the credential read that follows would use the
		// same store, and letting an unreadable binding mean "fine" would
		// make the guard vanish exactly when the store misbehaves.
		return exitcode.NewError(fmt.Errorf("reading the recorded site of the %s credential in context %q: %w", p, name, err))
	}

	want := siteBindingValue(cc.Site)
	if recorded == want {
		return nil
	}
	return exitcode.NewError(fmt.Errorf("context %q: the stored %s credential was issued for %s, but the context now names %s. atl does not send a credential to a host it was not issued for. If %s is really this context's site, run `atl context set-site %s %s`, which re-verifies the credential against it; otherwise put the site back the same way, or run `%s`",
		name, p, boundSiteLabel(recorded), boundSiteLabel(cc.Site), boundSiteLabel(cc.Site), name, siteArgument(cc.Site), renewCommand(name, p)))
}

// boundSiteLabel renders a site for a message, naming the no-site case rather
// than printing the "-" sentinel at a user.
func boundSiteLabel(site string) string {
	if site == "" || site == noSiteBinding {
		return "no site"
	}
	return site
}

// siteArgument is the value to hand `atl context set-site`, so the printed
// command is runnable as written even when the context currently has no
// site at all.
func siteArgument(site string) string {
	if site == "" {
		return "<host>"
	}
	return site
}

// checkRecordedSiteBinding is verifySiteBinding for the two credential
// sources that never reach the store: ATL_TOKEN/ATL_{PRODUCT}_TOKEN and
// credential_exec (spec §4.3, §4.7).
//
// Both are still redirectable by a config edit — an env token belongs to
// "the resolved context and its site" (spec §4.2), and a broker's token is
// no less sensitive — so a binding recorded by an earlier `atl login` in
// the same context is honoured here too. What it cannot do is invent one:
// if the context never logged in, or its store cannot be opened at all (the
// CI machine with no keyring, which is exactly who uses ATL_TOKEN), there
// is nothing recorded and the call is a no-op. That is a real limit and it
// is the reason the store-backed paths do not rely on this function.
func checkRecordedSiteBinding(cmd *cobra.Command, name string, cc *config.Context, p product.Product) error {
	st, err := openStoreFor(cmd, cc)
	if err != nil {
		return nil
	}
	return verifySiteBinding(st, name, cc, p, false)
}

// recordSiteBinding writes the binding for a credential that has just been
// stored under key, through the login's undo record so a rolled-back login
// takes the binding with it.
func recordSiteBinding(u *storeUndo, st store.Store, key, site string) error {
	return u.set(st, key, siteBindingValue(site))
}
