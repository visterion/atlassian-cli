package cmd

import (
	"net/url"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/api"
	"github.com/visterion/atlassian-cli/internal/product"
)

// NewConfluenceCommand builds `atl confluence`, the convenience surface for
// Confluence pages (spec §3.1). Every subcommand builds exactly the
// request the equivalent `atl api confluence …` call would (spec §4.1).
func NewConfluenceCommand() *cobra.Command { return newConfluenceCommand(resolveTarget) }

func newConfluenceCommand(resolve targetResolver) *cobra.Command {
	root := &cobra.Command{
		Use:   "confluence",
		Short: "Work with Confluence pages",
		Long: `Work with Confluence pages.

A deliberately small convenience layer over the same request builder
` + "`atl api confluence`" + ` uses; Confluence Cloud REST v2 is the reference for
everything else. Paths always keep the /wiki prefix, as in
/wiki/api/v2/pages.`,
		Example: `  atl confluence page list
  atl confluence page view 123456

  # Anything else goes through the escape hatch
  atl api confluence /wiki/api/v2/spaces --paginate`,
	}
	page := &cobra.Command{
		Use:   "page",
		Short: "List and view Confluence pages",
		Example: `  atl confluence page list
  atl confluence page view 123456`,
	}
	page.AddCommand(newConfluencePageListCommand(resolve))
	page.AddCommand(newConfluencePageViewCommand(resolve))
	root.AddCommand(page)
	return root
}

// confluencePath builds a v2 Confluence API path.
//
// V-5 (spec §9, blocking for §5, reported blocked in this task's report):
// whether the /wiki prefix is still required once the base already carries
// /ex/confluence/{cloudId} is unproven — the earlier "evidence" was a 404
// that only echoed the request path back, which shows nothing. This keeps
// /wiki/api/v2/… unconditionally, which matches spec §2.2's literal
// "Die Pfade lauten immer vollständig: … /wiki/api/v2/…" and the example
// already shipped in `atl api` (spec §3.2: `atl api confluence
// /wiki/api/v2/spaces …`) — so this is the same path convention already in
// use, not a second, divergent one. See confluence_integration_test.go for
// the settling test.
//
// The knob, if V-5 comes back the other way: this function is the single
// place to change — drop the "/wiki" prefix here when the base is the
// gateway (`strings.HasPrefix(base, "https://api.atlassian.com/ex/")`) and
// keep it for the classic site base. listSpec.path/viewSpec.path already
// take the resolved *apiTarget (which carries BaseURL), so conditioning on
// base kind needs no signature change, just a body change here and in the
// two call sites in this file.
func confluencePath(suffix string) string {
	return "/wiki/api/v2" + suffix
}

// confluencePageRow and confluencePagePairs are named so a test can drive
// them directly with a hand-built decoded JSON object.
func confluencePageRow(item map[string]any) []string {
	return []string{
		str(item, "id", ""),
		str(item, "title", ""),
		str(item, "spaceId", ""),
		str(item, "status", ""),
	}
}

func confluencePagePairs(item map[string]any) [][2]string {
	return [][2]string{
		{"ID", str(item, "id", "")},
		{"Title", str(item, "title", "")},
		{"Space ID", str(item, "spaceId", "")},
		{"Status", str(item, "status", "")},
		{"Version", str(item, "version.number", "")},
		{"Created At", str(item, "createdAt", "")},
	}
}

func newConfluencePageListCommand(resolve targetResolver) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List Confluence pages",
		Long: `List the pages visible to this credential, 25 per page, following
Confluence's pagination to the end (or to the default limit of 100 pages).

It is exactly this request, which is also the way to change it:

  atl api confluence -X GET /wiki/api/v2/pages -F limit=25 --paginate

There is no --space or --limit flag here — a narrower query is an
` + "`atl api`" + ` call. Output is a table (ID, TITLE, SPACE, STATUS) at a terminal
and a JSON array of pages otherwise.`,
		Example: `  atl confluence page list
  atl confluence page list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fields := &api.Fields{}
			must(fields.AddTyped("limit=25"))
			return runList(cmd, resolve, listSpec{
				product: product.Confluence,
				method:  "GET",
				path:    staticPath(confluencePath("/pages")),
				fields:  fields,
				columns: []string{"ID", "TITLE", "SPACE", "STATUS"},
				row:     confluencePageRow,
			})
		},
	}
}

func newConfluencePageViewCommand(resolve targetResolver) *cobra.Command {
	return &cobra.Command{
		Use:   "view <page-id>",
		Short: "View a Confluence page",
		Long: `Show one page: id, title, space id, status, version and creation date.

<page-id> is the numeric page id — Confluence v2 has no title lookup, so a
title has to be resolved through ` + "`atl confluence page list`" + ` first.
Equivalent to:

  atl api confluence /wiki/api/v2/pages/123456

which is also how to ask for the body: this command prints a fixed set of
fields as a table at a terminal, and the whole response as JSON otherwise.`,
		Example: `  atl confluence page view 123456
  atl confluence page view 123456 --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, resolve, viewSpec{
				product: product.Confluence,
				method:  "GET",
				path:    staticPath(confluencePath("/pages/" + url.PathEscape(args[0]))),
				pairs:   confluencePagePairs,
			})
		},
	}
}
