package cmd

import (
	"fmt"
	"net/url"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/api"
	"github.com/visterion/atlassian-cli/internal/product"
)

// NewJiraCommand builds `atl jira`, the convenience surface for Jira (spec
// §3.1). Every subcommand builds exactly the request the equivalent `atl
// api jira …` call would (spec §4.1) — see runList/runView in
// convenience.go.
func NewJiraCommand() *cobra.Command { return newJiraCommand(resolveTarget) }

func newJiraCommand(resolve targetResolver) *cobra.Command {
	root := &cobra.Command{
		Use:   "jira",
		Short: "Work with Jira issues",
	}
	issue := &cobra.Command{
		Use:   "issue",
		Short: "List and view Jira issues",
	}
	issue.AddCommand(newJiraIssueListCommand(resolve))
	issue.AddCommand(newJiraIssueViewCommand(resolve))
	root.AddCommand(issue)
	return root
}

// jiraIssueFields is the explicit field set every `issue list` request
// carries. /rest/api/3/search/jql may return only ids without one — that
// is V-7 (spec §9), still open — so this is not an optimisation but a
// silent-truncation guard (spec, "Behaviours to pin").
var jiraIssueFields = []string{"summary", "status", "assignee", "updated"}

func newJiraIssueListCommand(resolve targetResolver) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List Jira issues",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fields := &api.Fields{}
			// Mirrors spec §3.2's own example verbatim:
			//   atl api jira -X POST /rest/api/3/search/jql -F jql=… \
			//     -F maxResults=50 -F 'fields[]=summary' -F 'fields[]=status' …
			// This is not a second request-building path — it is the same
			// api.Fields the -F flag itself feeds, just populated directly.
			must(fields.AddTyped("jql=order by updated DESC"))
			must(fields.AddTyped("maxResults=50"))
			for _, f := range jiraIssueFields {
				must(fields.AddTyped("fields[]=" + f))
			}
			return runList(cmd, resolve, listSpec{
				product: product.Jira,
				method:  "POST",
				path:    staticPath("/rest/api/3/search/jql"),
				fields:  fields,
				columns: []string{"KEY", "SUMMARY", "STATUS", "ASSIGNEE", "UPDATED"},
				row:     jiraIssueRow,
			})
		},
	}
}

func newJiraIssueViewCommand(resolve targetResolver) *cobra.Command {
	return &cobra.Command{
		Use:   "view <issue-key>",
		Short: "View a Jira issue",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, resolve, viewSpec{
				product: product.Jira,
				method:  "GET",
				path:    staticPath("/rest/api/3/issue/" + url.PathEscape(args[0])),
				pairs:   jiraIssuePairs,
			})
		},
	}
}

// jiraIssueRow and jiraIssuePairs are named (rather than inline closures)
// so a test can drive them directly with a hand-built decoded JSON object,
// without going through an httptest server, to pin the exact field
// mapping and the "Unassigned" fallback.
func jiraIssueRow(item map[string]any) []string {
	return []string{
		str(item, "key", ""),
		str(item, "fields.summary", ""),
		str(item, "fields.status.name", ""),
		str(item, "fields.assignee.displayName", "Unassigned"),
		str(item, "fields.updated", ""),
	}
}

func jiraIssuePairs(item map[string]any) [][2]string {
	return [][2]string{
		{"Key", str(item, "key", "")},
		{"Summary", str(item, "fields.summary", "")},
		{"Status", str(item, "fields.status.name", "")},
		{"Assignee", str(item, "fields.assignee.displayName", "Unassigned")},
		{"Reporter", str(item, "fields.reporter.displayName", "")},
		{"Priority", str(item, "fields.priority.name", "")},
		{"Created", str(item, "fields.created", "")},
		{"Updated", str(item, "fields.updated", "")},
	}
}

// must panics on an api.Fields error from a key=value pair this file
// itself constructs (never user input): a failure here is a programming
// error in the literal above, not something a caller can hit at runtime.
func must(err error) {
	if err != nil {
		panic(fmt.Sprintf("convenience command built an invalid field: %v", err))
	}
}
