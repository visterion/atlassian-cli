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
	// bindingNamedStore is bindingRecorded for an ATL_TOKEN or
	// credential_exec context that *names* a credential store — `store:
	// file` in its config, or --store/ATL_STORE on this invocation. Naming
	// one is a statement that this context's bindings live there, so a
	// store that holds none is a store that lost one, and it is refused.
	// Without this arm the binding for both sources was switched off by
	// deleting a file that sits in the same directory as config.yml and is
	// owned by the same user (closing verification, blocking finding).
	bindingNamedStore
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
		if policy == bindingNamedStore {
			// The env/exec sources never write a binding, so the message
			// cannot advise a renewal the way the store-backed one does:
			// there is no credential here for `atl login` to replace. What
			// it can do is name the two states that produced this — a store
			// that lost its binding, and a context that names a store it
			// does not have — because only the reader can tell them apart.
			return exitcode.NewError(fmt.Errorf("context %q names a credential store, but that store has no record of which site its %s credential was issued for, so atl cannot tell whether %s is that site. The credential comes from ATL_TOKEN or credential_exec, which record nothing themselves, so a store that lost its binding and a context that never had one are the same picture from here — and atl refuses rather than guesses. %s",
				name, p, boundSiteLabel(cc.Site), recordedStoreRepairAdvice(name)))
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
	return fmt.Sprintf("Run `atl context set-site %s %s` to put the site back to the host the credential was issued for, re-verifying it there; from that state the same command is also how you move the context to a new host on purpose", name, recorded)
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

// checkRecordedSiteBinding is verifySiteBinding for the two credential
// sources that never reach the store: ATL_TOKEN/ATL_{PRODUCT}_TOKEN and
// credential_exec (spec §4.3, §4.7).
//
// Both are still redirectable by a config edit — an env token belongs to
// "the resolved context and its site" (spec §4.2), and a broker's token is
// no less sensitive — so a binding recorded by an earlier `atl login` in
// the same context is honoured here too.
//
// The question this function has to answer is when the *absence* of a
// binding is allowed to mean "fine". Until the closing verification it
// always did, and that made the guard removable with one `rm`: a context
// with `store: file` whose credentials.enc was deleted (or one byte of it
// flipped) reached this line, could not open or could not read the store,
// and handed the broker's token to the rewritten host at exit 0. The file
// sits next to config.yml and belongs to the same user, so it costs the
// attacker who edits `site:` nothing extra — the very setup §4.7 sends
// people to when they need more than the same-user limit.
//
// So the answer is the store the *config* names, which is the same
// evidence the site itself comes from:
//
//   - the context (or this invocation, via --store/ATL_STORE) names a
//     store: that is a statement about where this context's bindings live.
//     A store that cannot be selected, cannot be opened, or opens and holds
//     no binding is refused — the same reasoning as verifySiteBinding's
//     unreadable arm, one frame out: letting a store that misbehaves mean
//     "fine" makes the guard vanish exactly then.
//   - nothing names a store (`sel.Mode == ""`, no `store:` field, no flag,
//     no ATL_STORE): the call stays the no-op it always was. That is the
//     fresh CI machine with no keyring, which is exactly who uses
//     ATL_TOKEN, and the broker-only context that never ran `atl login`.
//     Nothing was ever recorded, so there is nothing to contradict.
//
// The honest limit, because it should not have to be rediscovered: an
// attacker who edits `site:` can also delete the `store:` line, and that
// reduces the context to the CI shape above. What is closed is every route
// that leaves config.yml's own claims intact — no change *outside* the
// config can silently switch the binding off any more. The store-backed
// sources never had this hole (bindingRequired refuses a missing binding
// outright), because taking the store away takes their credential with it;
// these two bring their own.
func checkRecordedSiteBinding(cmd *cobra.Command, name string, cc *config.Context, p product.Product, policy siteBindingPolicy) error {
	// No early return for bindingRebinding, though it is the one policy that
	// has to survive a store the checks below would refuse over: its only
	// caller, `atl context set-site`, opens that same store itself before it
	// asks for an authenticator, so a store that cannot be selected or
	// opened has already ended the command with the store's own error. An
	// arm for it here would be a guard with no reachable effect — this
	// codebase's defining defect — and the mutation that deleted it left the
	// suite green, which is how it was found. What still matters is that the
	// policy is not *promoted* below, and that is pinned.
	sel, err := storeSelection(cmd, contextStoreMode(cc))
	if err != nil {
		// Only a *named* store can fail to be selected: the default keyring
		// needs no path and no passphrase, so every error here comes from a
		// `store:` field, a --store flag or ATL_STORE.
		return exitcode.NewError(fmt.Errorf("context %q names a credential store atl cannot work out how to open (%w), so it cannot read which site its %s credential was issued for, and it will not send a credential to %s on the strength of the config file alone. %s",
			name, err, p, boundSiteLabel(cc.Site), recordedStoreRepairAdvice(name)))
	}
	st, err := openStore(sel)
	if err != nil {
		if sel.Mode == "" {
			return nil
		}
		return exitcode.NewError(fmt.Errorf("context %q names the %s credential store, which cannot be opened (%w), so atl cannot read which site its %s credential was issued for, and it will not send a credential to %s on the strength of the config file alone. %s",
			name, storeLabel(sel.Mode), err, p, boundSiteLabel(cc.Site), recordedStoreRepairAdvice(name)))
	}
	if sel.Mode != "" && policy == bindingRecorded {
		policy = bindingNamedStore
	}
	return verifySiteBinding(st, name, cc, p, policy)
}

// recordedStoreRepairAdvice is the repair for a context whose named store
// cannot answer "which site was this credential issued for?". It has to
// offer both directions, because only the reader knows which state is
// true: the store is real and broken (restore it), or the context has no
// store of its own and the `store:` field is left over from a machine that
// did (withdraw the claim). Naming `atl login --renew` here would be the
// funnel bindingRepairAdvice exists to avoid — for these two sources a
// renewal types a fresh token into a store neither of them reads.
func recordedStoreRepairAdvice(name string) string {
	return fmt.Sprintf("Make that store readable again — it is where `atl login` recorded the site — or, if context %q has no credential store of its own, remove its `store` field from %s and stop passing --store/ATL_STORE for it: a context that names no store is the fresh-CI-runner shape, where nothing was ever recorded and nothing is contradicted",
		name, configFileLabel())
}

// recordSiteBinding writes the binding for a credential that has just been
// stored under key, through the login's undo record so a rolled-back login
// takes the binding with it.
func recordSiteBinding(u *storeUndo, st store.Store, key, site string) error {
	return u.set(st, key, siteBindingValue(site))
}
