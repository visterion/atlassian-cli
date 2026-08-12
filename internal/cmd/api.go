package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/api"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/render"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// apiFlags holds the parsed flag set of `atl api`. The names and their
// meanings are gh's, deliberately (spec §3.2).
type apiFlags struct {
	method    string
	fields    []string
	rawFields []string
	headers   []string
	paginate  bool
	maxPages  int
	jq        string
	template  string
	include   bool
	input     string
	slurp     bool
}

// NewAPICommand builds `atl api`, the generic request command every other
// command is expected to be expressible in (spec §3.2, §4.1).
func NewAPICommand() *cobra.Command { return newAPICommand(resolveTarget) }

func newAPICommand(resolve targetResolver) *cobra.Command {
	f := &apiFlags{}
	c := &cobra.Command{
		Use:   "api {jira|confluence|bitbucket} <path>",
		Short: "Make an authenticated request to a product API",
		Long: "Make an authenticated request to a Jira, Confluence or Bitbucket API.\n\n" +
			"The path is always the product's full API path, e.g. /rest/api/3/myself.\n" +
			"-F/--field adds a typed parameter and -f/--raw-field a string one, as in gh;\n" +
			"key[]=value builds an array and key[sub]=value a nested object.\n" +
			"Adding parameters switches the request to POST unless -X says otherwise.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAPI(cmd, args, f, resolve)
		},
	}
	c.Flags().StringVarP(&f.method, "method", "X", "", "HTTP method (default GET, or POST when parameters are given)")
	c.Flags().StringArrayVarP(&f.fields, "field", "F", nil, "add a typed parameter in key=value format")
	c.Flags().StringArrayVarP(&f.rawFields, "raw-field", "f", nil, "add a string parameter in key=value format")
	c.Flags().StringArrayVarP(&f.headers, "header", "H", nil, "add an HTTP header in key:value format")
	c.Flags().BoolVar(&f.paginate, "paginate", false, "fetch all pages and emit one merged JSON array")
	c.Flags().IntVar(&f.maxPages, "max-pages", api.DefaultMaxPages, "page limit for --paginate")
	c.Flags().StringVar(&f.jq, "jq", "", "filter the response with a jq expression")
	c.Flags().StringVar(&f.template, "template", "", "format the response with a Go template")
	c.Flags().BoolVarP(&f.include, "include", "i", false, "print the response status line and headers")
	c.Flags().StringVar(&f.input, "input", "", "read the request body from a file, or - for stdin")
	c.Flags().BoolVar(&f.slurp, "slurp", false, "with --paginate: emit the page objects instead of the merged items")
	return c
}

func runAPI(cmd *cobra.Command, args []string, f *apiFlags, resolve targetResolver) error {
	cmd.SilenceUsage = true

	p, err := parseProduct(args[0])
	if err != nil {
		return err
	}
	path := args[1]

	// Flag-combination rules first, before anything touches the config or
	// the network: a usage error must not depend on whether the user
	// happens to be logged in.
	if err := checkFlagCombinations(cmd, f); err != nil {
		return err
	}

	fields, err := collectFields(f)
	if err != nil {
		return exitcode.NewError(err)
	}

	body, err := readInput(cmd, f.input)
	if err != nil {
		return exitcode.NewError(err)
	}

	// The effective method, not the -X flag: gh switches to POST as soon as
	// parameters are added, and the target-site line below hangs on this
	// value so an implicit POST cannot slip past it (spec §3.3).
	method := effectiveMethod(f.method, fields.Len() > 0, body != nil)

	target, err := resolve(cmd, p)
	if err != nil {
		return err
	}

	req, err := buildRequest(cmd.Context(), target, method, path, fields, body, f.headers)
	if err != nil {
		return err
	}

	printTargetSiteIfMutating(cmd, target, method)

	opts := render.DetectOptions(render.AsFile(cmd.OutOrStdout()), render.AsFile(cmd.ErrOrStderr()), forceJSON(cmd), f.jq, f.template)
	out, done := openOutput(cmd, opts)
	defer done()

	if f.paginate {
		return api.Paginate(cmd.Context(), api.PaginateOptions{
			Client:           target.Client,
			Request:          req,
			BaseURL:          target.BaseURL,
			Product:          string(p),
			Allowlist:        target.Allowlist,
			Auth:             target.Auth,
			LoginCommand:     target.LoginCommand,
			MaxPages:         f.maxPages,
			MaxPagesExplicit: cmd.Flags().Changed("max-pages"),
			Slurp:            f.slurp,
			Indent:           opts.StdoutIsTTY && f.jq == "" && f.template == "",
			Out:              out,
			Warnf:            func(format string, args ...any) { fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", args...) },
			Filter:           filterFor(f),
		})
	}
	return doSingle(cmd, target, req, f, opts, out, string(p))
}

func parseProduct(s string) (product.Product, error) {
	switch product.Product(s) {
	case product.Jira, product.Confluence, product.Bitbucket:
		return product.Product(s), nil
	}
	return "", exitcode.NewError(fmt.Errorf("unknown product %q: expected jira, confluence or bitbucket", s))
}

// checkFlagCombinations enforces the rules §3.2 fixes explicitly. Both are
// usage errors and therefore exit 1 (spec §3.4).
func checkFlagCombinations(cmd *cobra.Command, f *apiFlags) error {
	if f.paginate && f.include {
		return exitcode.NewError(fmt.Errorf("--paginate cannot be combined with -i/--include: header blocks between array elements would not be valid JSON"))
	}
	if f.slurp && !f.paginate {
		return exitcode.NewError(fmt.Errorf("--slurp only makes sense with --paginate: without it there is a single page and wrapping it in an array means nothing"))
	}
	if f.jq != "" && f.template != "" {
		return exitcode.NewError(fmt.Errorf("--jq and --template cannot be combined: pick one"))
	}
	if f.input != "" && (len(f.fields) > 0 || len(f.rawFields) > 0) {
		return exitcode.NewError(fmt.Errorf("--input cannot be combined with -F/--field or -f/--raw-field: the body would have two sources"))
	}
	if cmd.Flags().Changed("max-pages") && !f.paginate {
		return exitcode.NewError(fmt.Errorf("--max-pages only applies with --paginate"))
	}
	if f.maxPages < 1 {
		return exitcode.NewError(fmt.Errorf("--max-pages must be at least 1"))
	}
	return nil
}

func collectFields(f *apiFlags) (*api.Fields, error) {
	fields := &api.Fields{}
	for _, kv := range f.fields {
		if err := fields.AddTyped(kv); err != nil {
			return nil, err
		}
	}
	for _, kv := range f.rawFields {
		if err := fields.AddRaw(kv); err != nil {
			return nil, err
		}
	}
	return fields, nil
}

func readInput(cmd *cobra.Command, input string) ([]byte, error) {
	switch input {
	case "":
		return nil, nil
	case "-":
		return io.ReadAll(cmd.InOrStdin())
	default:
		// input is the value of --input, a path the invoking user names on
		// their own command line, exactly like `cat "$1"` -- there is no
		// remote or untrusted party who could supply this path on the
		// user's behalf, so gosec's file-inclusion concern does not apply.
		return os.ReadFile(input) // #nosec G304 -- user-supplied --input path, read like `cat`
	}
}

// effectiveMethod implements gh's rule verbatim: "Adding parameters via
// -F/--field automatically switches the request method to POST" (spec
// §3.3). An explicit -X always wins.
func effectiveMethod(explicit string, hasFields, hasBody bool) string {
	if explicit != "" {
		return strings.ToUpper(explicit)
	}
	if hasFields || hasBody {
		return http.MethodPost
	}
	return http.MethodGet
}

// usesQueryParams reports whether parameters belong in the query string
// rather than in the body. It is deliberately not the negation of
// isMutating: the two answer different questions (where do parameters go
// versus does this call change anything), and only this one mirrors gh.
func usesQueryParams(method string) bool {
	return strings.EqualFold(method, http.MethodGet)
}

// isMutating drives the target-site line on stderr, which must appear for
// anything that can change data — including methods gh would still send a
// body with.
func isMutating(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

func siteLabel(t *apiTarget) string {
	if t.Site != "" {
		return t.Site
	}
	return strings.TrimPrefix(strings.TrimPrefix(t.BaseURL, "https://"), "http://")
}

func buildRequest(ctx context.Context, target *apiTarget, method, path string, fields *api.Fields, input []byte, headers []string) (*http.Request, error) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// Concatenation, never RFC 3986 resolution: the base may carry the
	// /ex/{product}/{cloudId} gateway prefix, which resolution would drop
	// (spec §2.2).
	url := strings.TrimSuffix(target.BaseURL, "/") + path

	var body []byte
	switch {
	case input != nil:
		body = input
	case fields.Len() > 0 && usesQueryParams(method):
		// gh sends parameters as a query string for GET and as a JSON body
		// for every other method — literally `strings.EqualFold(method,
		// "GET")` in cli/cli's pkg/cmd/api/http.go. Keyed on GET alone, not
		// on "not mutating": that is gh's rule, and -X GET is the documented
		// escape hatch for sending parameters as a query string.
		q, err := fields.Query()
		if err != nil {
			return nil, exitcode.NewError(err)
		}
		sep := "?"
		if strings.Contains(url, "?") {
			sep = "&"
		}
		url += sep + q.Encode()
	case fields.Len() > 0:
		encoded, err := fields.JSON()
		if err != nil {
			return nil, exitcode.NewError(err)
		}
		body = encoded
	}

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, exitcode.NewError(err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return nil, exitcode.NewError(fmt.Errorf("invalid header %q: expected key:value", h))
		}
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	if target.Auth != nil {
		if err := target.Auth.Apply(req); err != nil {
			return nil, err
		}
	}
	return req, nil
}

func filterFor(f *apiFlags) func([]byte) ([]byte, error) {
	switch {
	case f.jq != "":
		return func(doc []byte) ([]byte, error) { return render.ApplyJQ(doc, f.jq) }
	case f.template != "":
		return func(doc []byte) ([]byte, error) { return render.ApplyTemplate(doc, f.template) }
	default:
		return nil
	}
}

// openOutput routes stdout through the pager when a human is watching and
// no machine-readable filter was requested. The pager's exit status is
// discarded: atl's exit code is its own (spec §3.3).
//
// Whatever it returns is wrapped in transport.RedactWriter (final review
// I-2), so redaction is a property of the output path rather than something
// each of the writers below has to remember. Response bodies, filtered
// output and paginated pages all reach stdout through here, and all of them
// are server-controlled: `atl api -i` on a server that reflects the
// Authorization header used to print the credential outright.
func openOutput(cmd *cobra.Command, opts render.Options) (io.Writer, func()) {
	out, done := cmd.OutOrStdout(), func() {}
	if opts.PagerEnabled() {
		out, done = render.Pager(cmd.OutOrStdout(), "")
	}
	// Wrapped once, after the branch rather than inside each arm: two
	// wrapping sites would be two places to forget, and the pager arm is
	// the one a test reaches least often.
	return transport.RedactWriter(out), done
}

func doSingle(cmd *cobra.Command, target *apiTarget, req *http.Request, f *apiFlags, opts render.Options, out io.Writer, productName string) error {
	resp, err := target.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return api.NormalizeError(productName, resp, body).ApplyLoginHint(target.LoginCommand)
	}

	if f.include {
		writeStatusAndHeaders(out, resp)
	}
	if filter := filterFor(f); filter != nil {
		filtered, err := filter(body)
		if err != nil {
			return exitcode.NewError(err)
		}
		_, err = out.Write(filtered)
		return err
	}
	return writeJSON(out, body, opts.StdoutIsTTY)
}

// writeStatusAndHeaders prints the response status line and headers for
// `atl api -i`. Each header goes through transport.Redact -- the full form,
// pattern included -- rather than only through the RedactWriter openOutput
// installed: a header line is exactly the shape the Authorization pattern
// exists for, and it catches a reflected credential that nothing managed to
// register (a proxy echoing an upstream Authorization header of its own,
// say). On a response body the same pattern would be destructive, which is
// why that one gets RedactSecrets only (transport.RedactSecrets).
func writeStatusAndHeaders(out io.Writer, resp *http.Response) {
	fmt.Fprintf(out, "%s %s\n", resp.Proto, resp.Status)
	names := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range resp.Header[k] {
			fmt.Fprintln(out, transport.Redact(k+": "+v))
		}
	}
	fmt.Fprintln(out)
}

// writeJSON emits the response body as JSON: indented at a terminal,
// compact in a pipe. atl api never renders a table — its responses have no
// fixed column schema, and switching shape by TTY would mean the same call
// returns different data depending on where it runs (spec §3.3).
func writeJSON(out io.Writer, body []byte, tty bool) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if !json.Valid(trimmed) {
		// A successful response that is not JSON (e.g. an attachment
		// download) is passed through untouched rather than mangled.
		_, err := out.Write(body)
		return err
	}
	var buf bytes.Buffer
	if tty {
		if err := json.Indent(&buf, trimmed, "", "  "); err != nil {
			return err
		}
	} else {
		if err := json.Compact(&buf, trimmed); err != nil {
			return err
		}
	}
	buf.WriteByte('\n')
	_, err := out.Write(buf.Bytes())
	return err
}

// forceJSON reads the global --json flag. atl api emits JSON either way,
// but the flag still influences the pager and indentation decisions in
// render.Options.
func forceJSON(cmd *cobra.Command) bool {
	v, err := cmd.Flags().GetBool("json")
	return err == nil && v
}
