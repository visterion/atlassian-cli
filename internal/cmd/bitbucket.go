package cmd

import (
	"fmt"
	"net/url"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/api"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// NewBitbucketCommand builds `atl bitbucket`, the convenience surface for
// Bitbucket repositories and pull requests (spec §3.1). Every subcommand
// builds exactly the request the equivalent `atl api bitbucket …` call
// would (spec §4.1).
//
// V-3 (spec §9, open, not blocking): the exact scope set a Bitbucket token
// needs for `repo list` and `pr list` is unverified. Not a blocker for
// this task — it only affects which scopes a user's token must carry —
// but noted here since these are exactly the commands V-3 names.
func NewBitbucketCommand() *cobra.Command { return newBitbucketCommand(resolveTarget) }

func newBitbucketCommand(resolve targetResolver) *cobra.Command {
	root := &cobra.Command{
		Use:   "bitbucket",
		Short: "Work with Bitbucket repositories and pull requests",
		Long: `Work with Bitbucket Cloud repositories and pull requests.

Every command here works inside the context's bitbucket_workspace, which is
recorded once (` + "`atl login --bitbucket-workspace`" + `, or
` + "`atl config set contexts.<name>.bitbucket_workspace <ws>`" + `) rather than
passed per call; a context without one is an error naming that command.

Bitbucket is a separate system from Jira and Confluence: its own API host,
its own OAuth consumers, no cloud id and no site. Anything these commands do
not cover goes through ` + "`atl api bitbucket`" + `, with Bitbucket Cloud REST as the
reference.`,
		Example: `  atl bitbucket repo list
  atl bitbucket pr list my-repo
  atl bitbucket pr view my-repo 42

  # Anything else goes through the escape hatch; {workspace} is yours to fill
  atl api bitbucket /2.0/repositories/my-workspace --paginate`,
	}
	root.AddCommand(newBitbucketRepoCommand(resolve))
	pr := &cobra.Command{
		Use:   "pr",
		Short: "List and view Bitbucket pull requests",
		Example: `  atl bitbucket pr list my-repo
  atl bitbucket pr view my-repo 42`,
	}
	pr.AddCommand(newBitbucketPRListCommand(resolve))
	pr.AddCommand(newBitbucketPRViewCommand(resolve))
	root.AddCommand(pr)
	return root
}

func newBitbucketRepoCommand(resolve targetResolver) *cobra.Command {
	repo := &cobra.Command{
		Use:     "repo",
		Short:   "List Bitbucket repositories",
		Example: `  atl bitbucket repo list`,
	}
	repo.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List repositories in the context's workspace",
		Long: `List the repositories of the context's bitbucket_workspace, 50 per page,
following Bitbucket's pagination to the end (or to the default limit of 100
pages).

It is exactly this request, with <workspace> taken from the context:

  atl api bitbucket -X GET /2.0/repositories/<workspace> -F pagelen=50 --paginate

There is no --workspace flag: the workspace comes from the context alone, so
one command cannot silently act on another workspace. Output is a table
(NAME, SLUG, PRIVATE, UPDATED) at a terminal and a JSON array otherwise.`,
		Example: `  atl bitbucket repo list
  atl bitbucket repo list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fields := &api.Fields{}
			must(fields.AddTyped("pagelen=50"))
			return runList(cmd, resolve, listSpec{
				product: product.Bitbucket,
				method:  "GET",
				path: func(target *apiTarget) (string, error) {
					ws, err := requireBitbucketWorkspace(target)
					if err != nil {
						return "", err
					}
					return "/2.0/repositories/" + url.PathEscape(ws), nil
				},
				fields:  fields,
				columns: []string{"NAME", "SLUG", "PRIVATE", "UPDATED"},
				row:     bitbucketRepoRow,
			})
		},
	})
	return repo
}

func newBitbucketPRListCommand(resolve targetResolver) *cobra.Command {
	return &cobra.Command{
		Use:   "list <repo-slug>",
		Short: "List pull requests in a repository",
		Long: `List the pull requests of one repository in the context's workspace, 50 per
page, following Bitbucket's pagination to the end (or to the default limit of
100 pages).

<repo-slug> is the repository slug alone, not workspace/slug: the workspace
comes from the context. It is exactly this request:

  atl api bitbucket -X GET /2.0/repositories/<workspace>/<repo-slug>/pullrequests -F pagelen=50 --paginate

Which states Bitbucket includes is Bitbucket's own default; asking for others
means adding -F 'state=MERGED' to the ` + "`atl api`" + ` form above, as there is no
--state flag here. Output is a table (ID, TITLE, STATE, AUTHOR) at a terminal
and a JSON array otherwise.`,
		Example: `  atl bitbucket pr list my-repo
  atl bitbucket pr list my-repo --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fields := &api.Fields{}
			must(fields.AddTyped("pagelen=50"))
			return runList(cmd, resolve, listSpec{
				product: product.Bitbucket,
				method:  "GET",
				path: func(target *apiTarget) (string, error) {
					ws, err := requireBitbucketWorkspace(target)
					if err != nil {
						return "", err
					}
					return "/2.0/repositories/" + url.PathEscape(ws) + "/" + url.PathEscape(args[0]) + "/pullrequests", nil
				},
				fields:  fields,
				columns: []string{"ID", "TITLE", "STATE", "AUTHOR"},
				row:     bitbucketPRRow,
			})
		},
	}
}

func newBitbucketPRViewCommand(resolve targetResolver) *cobra.Command {
	return &cobra.Command{
		Use:   "view <repo-slug> <pr-id>",
		Short: "View a pull request",
		Long: `Show one pull request: id, title, state, author, source and destination
branch, and its timestamps.

<repo-slug> is the slug alone (the workspace comes from the context) and
<pr-id> the numeric pull request id. Equivalent to:

  atl api bitbucket /2.0/repositories/<workspace>/<repo-slug>/pullrequests/42

which is also how to get the description and the diff links: this command
prints a fixed set of fields as a table at a terminal, and the whole response
as JSON otherwise.`,
		Example: `  atl bitbucket pr view my-repo 42
  atl bitbucket pr view my-repo 42 --json`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, resolve, viewSpec{
				product: product.Bitbucket,
				method:  "GET",
				path: func(target *apiTarget) (string, error) {
					ws, err := requireBitbucketWorkspace(target)
					if err != nil {
						return "", err
					}
					return "/2.0/repositories/" + url.PathEscape(ws) + "/" + url.PathEscape(args[0]) + "/pullrequests/" + url.PathEscape(args[1]), nil
				},
				pairs: bitbucketPRPairs,
			})
		},
	}
}

// bitbucketRepoRow, bitbucketPRRow and bitbucketPRPairs are named so a
// test can drive them directly with a hand-built decoded JSON object.
//
// NAME uses "name" (the repository's display name), not "full_name"
// ("{workspace}/{slug}"): next to a SLUG column the latter mostly just
// repeats the workspace and slug already shown elsewhere in the row
// (task 11 review, minor).
func bitbucketRepoRow(item map[string]any) []string {
	return []string{
		str(item, "name", ""),
		str(item, "slug", ""),
		str(item, "is_private", ""),
		str(item, "updated_on", ""),
	}
}

func bitbucketPRRow(item map[string]any) []string {
	return []string{
		str(item, "id", ""),
		str(item, "title", ""),
		str(item, "state", ""),
		str(item, "author.display_name", ""),
	}
}

func bitbucketPRPairs(item map[string]any) [][2]string {
	return [][2]string{
		{"ID", str(item, "id", "")},
		{"Title", str(item, "title", "")},
		{"State", str(item, "state", "")},
		{"Author", str(item, "author.display_name", "")},
		{"Source", str(item, "source.branch.name", "")},
		{"Destination", str(item, "destination.branch.name", "")},
		{"Created On", str(item, "created_on", "")},
		{"Updated On", str(item, "updated_on", "")},
	}
}

// requireBitbucketWorkspace reads the workspace off an already-resolved
// target. These commands have no --workspace flag of their own (spec
// §3.1's flag table lists none for them), so the workspace only ever comes
// from the context (spec §4.2); a context without one is a clear error
// rather than a request to a malformed "/2.0/repositories/" path.
func requireBitbucketWorkspace(target *apiTarget) (string, error) {
	if target.BitbucketWorkspace == "" {
		// Both commands this used to name were advice that cannot work
		// (final review X-5):
		//
		//   - `atl context create --bitbucket-workspace` always fails
		//     here: the context this message is about exists, and create
		//     refuses an existing name.
		//   - `atl login --bitbucket-workspace` exits 0 and, on a
		//     bitbucket-oauth context, rewrites credential_kind to
		//     api-token — stranding the recorded oauth.client_id and
		//     making the stored refresh token unreachable. The one place
		//     that prints workspace advice correctly, the tail of
		//     runBitbucketOAuthLogin, names `atl config set` for exactly
		//     this reason, so both now share setWorkspaceCommand.
		//
		// The config route is the only one that is right on every context
		// shape, because recording a workspace is a config edit and not a
		// login at all — nothing about the credential changes.
		return "", exitcode.NewError(fmt.Errorf("context %q has no bitbucket_workspace, which `atl bitbucket` commands need: run `%s`", target.ContextName, setWorkspaceCommand(target.ContextName, "<workspace>")))
	}
	return target.BitbucketWorkspace, nil
}

// setWorkspaceCommand spells the one command that records a Bitbucket
// workspace on an existing context. It is a config edit, not a login: no
// credential changes, so no provider can be downgraded by running it. Both
// sites that offer it call this rather than spelling it themselves (final
// review X-5).
func setWorkspaceCommand(name, workspace string) string {
	return fmt.Sprintf("atl config set contexts.%s.bitbucket_workspace %s", name, workspace)
}
