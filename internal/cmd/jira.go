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
		Long: `Work with Jira issues.

This is a deliberately small convenience layer over the same request builder
` + "`atl api jira`" + ` uses — everything it does not cover is reachable there, with
Atlassian's Jira Cloud platform REST v3 as the reference.`,
		Example: `  atl jira issue list
  atl jira issue view PROJ-123

  # Anything else goes through the escape hatch
  atl api jira /rest/api/3/project/search`,
	}
	issue := &cobra.Command{
		Use:   "issue",
		Short: "List and view Jira issues",
		Example: `  atl jira issue list
  atl jira issue view PROJ-123`,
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
		Long: `List the issues visible to this credential, most recently updated first, 50
per page, following Jira's pagination to the end (or to the default limit of
100 pages).

It is exactly this request, which is also the way to change it:

  atl api jira -X POST /rest/api/3/search/jql -F 'jql=order by updated DESC' \
    -F maxResults=50 -F 'fields[]=summary' -F 'fields[]=status' \
    -F 'fields[]=assignee' -F 'fields[]=updated' --paginate

The field list is explicit on purpose: /rest/api/3/search/jql may return bare
ids without one. There is no --jql, --limit or --max-pages flag here — a
different query is an ` + "`atl api`" + ` call, not another flag.

The search is a POST because a JQL query is too large for a query string, so
the "→ context … · site …" line appears even though nothing is written.
Output is a table at a terminal and a JSON array of issues otherwise. If the
result runs past the default page limit, the items already fetched are
printed and the exit code is 1 with the ` + "`atl api`" + ` command that can raise it.`,
		Example: `  atl jira issue list
  atl jira issue list --json --context acme`,
		Args: cobra.NoArgs,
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
		Long: `Show one issue: key, summary, status, assignee, reporter, priority, created
and updated.

<issue-key> is an issue key such as PROJ-123 (an issue id works too, as
/rest/api/3/issue/{issueIdOrKey} accepts both). Equivalent to:

  atl api jira /rest/api/3/issue/PROJ-123

which is also how to get the full issue object, comments and all — this
command prints a fixed set of fields as a table at a terminal, and the whole
response as JSON otherwise.`,
		Example: `  atl jira issue view PROJ-123
  atl jira issue view PROJ-123 --json`,
		Args: cobra.ExactArgs(1),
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
