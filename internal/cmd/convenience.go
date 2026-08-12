package cmd

// Shared scaffolding for the convenience commands (spec §3.1: `atl jira
// issue list|view`, `atl confluence page list|view`, `atl bitbucket repo
// list`, `pr list|view`).
//
// The one rule that matters (spec §4.1): every convenience command builds
// exactly the request `atl api` would build for the same call. That is why
// runList and runView are wrappers around buildRequest and api.Paginate —
// the same seams `atl api` (internal/cmd/api.go) uses — rather than a
// second request- or pagination-layer. The only thing added here is output
// shaping: a table at a TTY, the identical JSON `atl api` would print
// otherwise (spec §3.3).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/api"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/render"
)

// listSpec describes one `… list` command: the request to build (through
// the same buildRequest and api.Paginate every `atl api --paginate` call
// goes through) and how to turn one harvested item into a table row.
type listSpec struct {
	product product.Product
	method  string
	// path builds the request path from the resolved target. It receives
	// the target (rather than the spec carrying a plain string) so a
	// command that needs something out of the context — e.g. Bitbucket's
	// workspace — can build its path from one resolveTarget call instead
	// of resolving twice: a second resolution would re-run the §4.3 probe
	// and print the §3.5 expiry warnings a second time on every
	// invocation.
	path    func(target *apiTarget) (string, error)
	fields  *api.Fields
	columns []string
	row     func(item map[string]any) []string
}

// runList resolves the target, builds the request exactly as `atl api`
// would (buildRequest, the same function §4.1 requires), and paginates it
// to completion via api.Paginate — the same adapters and termination rules
// as `atl api --paginate` (spec §5), not a second implementation. Output
// then follows spec §3.3: a table at a TTY, the merged JSON array
// otherwise, byte-identical to what `atl api --paginate` would print for
// the same request.
func runList(cmd *cobra.Command, resolve targetResolver, spec listSpec) error {
	cmd.SilenceUsage = true

	target, err := resolve(cmd, spec.product)
	if err != nil {
		return err
	}
	path, err := spec.path(target)
	if err != nil {
		return err
	}

	req, err := buildRequest(cmd.Context(), target, spec.method, path, orEmptyFields(spec.fields), nil, nil)
	if err != nil {
		return err
	}

	// The effective method decides the warning, exactly as it does for
	// `atl api` (spec §3.3): the same POST must print the same line
	// whichever command issued it. `issue list` is a read-only search
	// expressed as a POST because the query is too large for a query
	// string — the spec ties this warning to the effective method with no
	// carve-out for that, so none is made here either (task 11 review,
	// I-2).
	printTargetSiteIfMutating(cmd, target, spec.method)

	opts := render.DetectOptions(render.AsFile(cmd.OutOrStdout()), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), "", "")

	var buf bytes.Buffer
	paginateErr := api.Paginate(cmd.Context(), api.PaginateOptions{
		Client:       target.Client,
		Request:      req,
		BaseURL:      target.BaseURL,
		Product:      string(spec.product),
		Allowlist:    target.Allowlist,
		Auth:         target.Auth,
		LoginCommand: target.LoginCommand,
		Out:          &buf,
		Warnf:        func(format string, args ...any) { fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", args...) },
		// These commands have no --max-pages flag of their own, so the
		// default "pass --max-pages to raise it" message would send a user
		// to a flag that does not exist here (task 11 review, I-3).
		DefaultLimitError: func(limit, harvested int) error {
			return exitcode.NewError(fmt.Errorf(
				"reached the default page limit (%d pages, %d items) with more pages available; this command has no --max-pages flag — the %d items already fetched are shown above; for the full result run `atl api %s -X %s %s --paginate --max-pages N` with the same parameters",
				limit, harvested, harvested, spec.product, spec.method, path))
		},
	})

	out, done := openOutput(cmd, opts)
	defer done()

	// api.Paginate's emitter closes the array before returning any error
	// (spec §5: "the harvest must survive ... a page limit or a mid-run
	// HTTP error"), so whatever is in buf is the complete, valid partial
	// result even when paginateErr != nil. Render it before ever
	// returning, rather than discarding it on the error path (task 11
	// review, I-3: this used to drop the harvest and then claim in the
	// error text that it was "on stdout" — a claim only true if it is
	// actually rendered first).
	if renderErr := renderList(out, buf.Bytes(), spec, opts); renderErr != nil {
		if paginateErr != nil {
			return paginateErr
		}
		return renderErr
	}
	return paginateErr
}

// renderList turns the harvested JSON array (already collected by
// api.Paginate) into the command's output: the merged array in JSON mode,
// a table otherwise. Split out from runList (task 11 review, I-1) so a
// test can drive it directly with render.Options{StdoutIsTTY: true} — the
// table branch is unreachable through the cobra-level test harness, whose
// captured output is a bytes.Buffer, never a real terminal.
func renderList(out io.Writer, body []byte, spec listSpec, opts render.Options) error {
	if opts.UseJSON() {
		return writeJSON(out, body, opts.StdoutIsTTY)
	}

	var items []map[string]any
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return exitcode.NewError(fmt.Errorf("parsing %s response: %w", spec.product, err))
		}
	}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		rows = append(rows, spec.row(item))
	}
	return render.Table(out, spec.columns, rows, opts)
}

// viewSpec describes one `… view` command: a single, non-paginated request
// (again through buildRequest) whose result is either one JSON object or a
// FIELD/VALUE table.
type viewSpec struct {
	product product.Product
	method  string
	// path is the same target-aware path builder as listSpec.path, for the
	// same reason (avoiding a second resolveTarget call).
	path   func(target *apiTarget) (string, error)
	fields *api.Fields
	pairs  func(item map[string]any) [][2]string
}

// runView resolves the target, builds the single request exactly as `atl
// api` would, executes it once (no pagination — a view fetches one item)
// and normalises any error through api.NormalizeError, the same
// normaliser doSingle (internal/cmd/api.go) uses. Output follows the same
// table-at-TTY/JSON-in-pipe rule as runList.
func runView(cmd *cobra.Command, resolve targetResolver, spec viewSpec) error {
	cmd.SilenceUsage = true

	target, err := resolve(cmd, spec.product)
	if err != nil {
		return err
	}
	path, err := spec.path(target)
	if err != nil {
		return err
	}

	req, err := buildRequest(cmd.Context(), target, spec.method, path, orEmptyFields(spec.fields), nil, nil)
	if err != nil {
		return err
	}

	// See runList's identical call: the warning keys on the effective
	// method, not on which command issued the request (spec §3.3, task 11
	// review I-2). Every view command today is a GET, so this is a no-op
	// in practice, but it keeps the two code paths from silently diverging
	// if a future view ever needs something other than GET.
	printTargetSiteIfMutating(cmd, target, spec.method)

	resp, err := target.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		return api.NormalizeError(string(spec.product), resp, body).ApplyLoginHint(target.LoginCommand)
	}

	opts := render.DetectOptions(render.AsFile(cmd.OutOrStdout()), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), "", "")
	out, done := openOutput(cmd, opts)
	defer done()

	return renderView(out, body, spec, opts)
}

// renderView is runView's rendering half, split out for the same reason as
// renderList (task 11 review, I-1): a test can exercise the table branch
// directly with render.Options{StdoutIsTTY: true}.
func renderView(out io.Writer, body []byte, spec viewSpec, opts render.Options) error {
	if opts.UseJSON() {
		return writeJSON(out, body, opts.StdoutIsTTY)
	}

	var item map[string]any
	if err := json.Unmarshal(body, &item); err != nil {
		return exitcode.NewError(fmt.Errorf("parsing %s response: %w", spec.product, err))
	}
	pairs := spec.pairs(item)
	rows := make([][]string, len(pairs))
	for i, p := range pairs {
		rows[i] = []string{p[0], p[1]}
	}
	return render.Table(out, []string{"FIELD", "VALUE"}, rows, opts)
}

// printTargetSiteIfMutating writes the spec §3.3 target-site line
// ("→ context ... · site ...") to stderr when method is mutating, exactly
// as runAPI (internal/cmd/api.go) does for `atl api`. Shared by both so
// the same effective POST prints the same line regardless of which
// command issued it (task 11 review, C-1/I-2 area): before this helper
// existed, runList/runView had no such check at all.
func printTargetSiteIfMutating(cmd *cobra.Command, target *apiTarget, method string) {
	if isMutating(method) {
		fmt.Fprintf(cmd.ErrOrStderr(), "→ context %q · site %s\n", target.ContextName, siteLabel(target))
	}
}

// orEmptyFields returns fields unchanged, or a fresh empty *api.Fields when
// fields is nil: buildRequest calls fields.Len() unconditionally
// (internal/cmd/api.go), and a view command with no query parameters of
// its own (e.g. `atl jira issue view`) has no reason to construct one
// just to avoid a nil receiver.
func orEmptyFields(fields *api.Fields) *api.Fields {
	if fields == nil {
		return &api.Fields{}
	}
	return fields
}

// staticPath adapts a path that does not depend on the resolved target
// (everything but the Bitbucket commands, which need the workspace out of
// the context) to the listSpec/viewSpec path signature.
func staticPath(p string) func(*apiTarget) (string, error) {
	return func(*apiTarget) (string, error) { return p, nil }
}

// ---------------------------------------------------------------------------
// JSON field extraction helpers shared by the row/pairs functions below.
// ---------------------------------------------------------------------------

// getPath reads a dot-separated path out of a decoded JSON object
// (map[string]any), returning "" for anything missing along the way
// rather than panicking — a field a caller expects (e.g. fields.assignee)
// is frequently absent (an unassigned issue), and that is data, not an
// error.
func getPath(v map[string]any, path string) any {
	var cur any = v
	for _, part := range splitPath(path) {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[part]
		if !ok {
			return nil
		}
	}
	return cur
}

func splitPath(path string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(path); i++ {
		if path[i] == '.' {
			parts = append(parts, path[start:i])
			start = i + 1
		}
	}
	parts = append(parts, path[start:])
	return parts
}

// str reads getPath's result as a display string, with a placeholder for
// anything missing.
func str(v map[string]any, path, empty string) string {
	s := stringify(getPath(v, path))
	if s == "" {
		return empty
	}
	return s
}

// stringify renders one decoded JSON value (string, float64, bool, nil, or
// a nested object/array as a fallback) as a table cell.
func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return ""
		}
		return string(b)
	}
}
