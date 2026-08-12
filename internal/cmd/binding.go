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

// siteBindingPolicy says what a caller expects of the binding beside a
// credential. It replaces the earlier bool, which could only say "a missing
// binding is fatal" and had no way to express the third case — the command
// whose whole purpose is to move the binding.
type siteBindingPolicy int

const (
	// bindingRequired is every ordinary read of a credential out of the
	// store. A missing binding is refused: that is what a store someone has
	// been editing looks like.
	bindingRequired siteBindingPolicy = iota
	// bindingRecorded is ATL_TOKEN and credential_exec: a recorded binding
	// is honoured, its absence is not an error, because those sources never
	// write one.
	bindingRecorded
	// bindingRebinding is `atl context set-site` reading the credential it
	// is about to re-verify against, and re-bind to, a new host. Enforcing
	// the old binding here would make the command unable to do the one thing
	// it exists for — and unable to repair the mismatch its own error
	// message advises it for. It gives away nothing the enforced policy
	// protects: set-site confirms interactively, requires --yes without a
	// terminal, and sends the credential only to the host named on its
	// command line (spec §4.5, §4.7's honest limit).
	bindingRebinding
)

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
// policy distinguishes the three classes of caller:
//
//   - bindingRequired for every path that reads the credential *out of the
//     store* (tokenFromStore, newAtlassianOAuth, newBitbucketOAuth): a stored
//     credential with no binding beside it is refused, because that is what
//     a store someone has been fiddling with looks like. Every `atl login`
//     writes one.
//   - bindingRecorded for the two sources that never touch the store —
//     ATL_TOKEN and credential_exec. There is nothing to write a binding next
//     to, so a recorded one is honoured when this context has ever logged in
//     and its store can be read, and its absence is not an error. See
//     checkRecordedSiteBinding.
//   - bindingRebinding for `atl context set-site`, the one command whose job
//     is to move the binding. See its doc comment below.
func verifySiteBinding(st store.Store, name string, cc *config.Context, p product.Product, policy siteBindingPolicy) error {
	if policy == bindingRebinding {
		return nil
	}
	key := siteBindingKey(name, cc, p)
	recorded, err := st.Get(key)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if policy == bindingRecorded {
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
	// The re-issue clause names the host the new token would go to, because
	// on a tampered `site` that host is the attacker's: a renewal is a
	// legitimate answer only if the reader recognises where it points. The
	// prompt that reads the token names it again (readToken), which is the
	// last moment before the secret is typed.
	reissue := fmt.Sprintf("If the credential should instead be re-issued, run `%s`", renewCommand(name, p))
	if cc.Site != "" {
		reissue = fmt.Sprintf("If the credential should instead be re-issued for %s, run `%s` — that sends a *new* token there", cc.Site, renewCommand(name, p))
	}
	return exitcode.NewError(fmt.Errorf("context %q: the stored %s credential was issued for %s, but the context now names %s. atl does not send a credential to a host it was not issued for. %s. %s",
		name, p, boundSiteLabel(recorded), boundSiteLabel(cc.Site), bindingRepairAdvice(name, recorded), reissue))
}

// bindingRepairAdvice spells the repair for a mismatch: put the site back to
// the host the credential was issued for. That is the direction that works —
// and the direction the message used to get wrong (final review, closing
// round). It printed `atl context set-site <the context's current site>`,
// which runContextSetSite refuses outright ("already uses site X"), leaving
// `atl login --renew` as the only runnable suggestion — a suggestion that
// re-binds to the rewritten host and sends a freshly typed token there. A
// refusal must not funnel the user into that.
//
// From the repaired state, the same command is also the supported way to
// move the context on purpose (spec §4.5's custom domains), which is why it
// is named as both.
func bindingRepairAdvice(name, recorded string) string {
	if recorded == noSiteBinding {
		// set-site has no spelling for "no site" (its HOST argument is
		// required), so advising it here would be advice that cannot work.
		// The credential belongs to a context without a site — a pure
		// Bitbucket context, spec §4.2 — and the repair is to take the
		// hand-added `site` line back out.
		return fmt.Sprintf("Remove the `site` field of context %q from %s, which is where it was added: this credential was issued for a context with no site", name, configFileLabel())
	}
	return fmt.Sprintf("Run `atl context set-site %s %s` to put the site back to the host the credential was issued for, re-verifying it there; from that state the same command is also how you move the context to a new host on purpose", name, recorded+"")
}

// configFileLabel names the config file in a message, degrading to a
// description when its location cannot be determined — a message about a
// hand edit has to say which file to hand-edit back.
func configFileLabel() string {
	path, err := config.Path()
	if err != nil {
		return "the atl config file"
	}
	return path
}

// boundSiteLabel renders a site for a message, naming the no-site case rather
// than printing the "-" sentinel at a user.
func boundSiteLabel(site string) string {
	if site == "" || site == noSiteBinding {
		return "no site"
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
// recordedPolicy is policy as it applies to the two sources that never
// write a binding: an enforced read becomes bindingRecorded (honour one if
// an earlier login left it, do not demand it), while a re-binding read
// stays a re-binding read. Written as a mapping rather than a bare
// `bindingRecorded` so `atl context set-site` can repair a mismatched
// credential_exec context too.
func recordedPolicy(policy siteBindingPolicy) siteBindingPolicy {
	if policy == bindingRebinding {
		return bindingRebinding
	}
	return bindingRecorded
}

func checkRecordedSiteBinding(cmd *cobra.Command, name string, cc *config.Context, p product.Product, policy siteBindingPolicy) error {
	st, err := openStoreFor(cmd, cc)
	if err != nil {
		return nil
	}
	return verifySiteBinding(st, name, cc, p, policy)
}

// recordSiteBinding writes the binding for a credential that has just been
// stored under key, through the login's undo record so a rolled-back login
// takes the binding with it.
func recordSiteBinding(u *storeUndo, st store.Store, key, site string) error {
	return u.set(st, key, siteBindingValue(site))
}
