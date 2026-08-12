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
	}
	root.AddCommand(newBitbucketRepoCommand(resolve))
	pr := &cobra.Command{
		Use:   "pr",
		Short: "List and view Bitbucket pull requests",
	}
	pr.AddCommand(newBitbucketPRListCommand(resolve))
	pr.AddCommand(newBitbucketPRViewCommand(resolve))
	root.AddCommand(pr)
	return root
}

func newBitbucketRepoCommand(resolve targetResolver) *cobra.Command {
	repo := &cobra.Command{
		Use:   "repo",
		Short: "List Bitbucket repositories",
	}
	repo.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List repositories in the context's workspace",
		Args:  cobra.NoArgs,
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
		Args:  cobra.ExactArgs(1),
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
		Args:  cobra.ExactArgs(2),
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
		return "", exitcode.NewError(fmt.Errorf("context %q has no bitbucket_workspace: run atl context create --bitbucket-workspace or atl login --bitbucket-workspace", target.ContextName))
	}
	return target.BitbucketWorkspace, nil
}
