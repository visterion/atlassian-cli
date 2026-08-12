package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// DefaultMaxPages is the page limit that applies when --max-pages was not
// given. Reaching it with a further page pending is exit 1, not a silent
// truncation: the user never chose this number (spec §5).
const DefaultMaxPages = 100

// PaginateOptions configures one --paginate run.
type PaginateOptions struct {
	// Client is the single hardened HTTP client (spec §4.1). Required.
	Client *http.Client
	// Request is the first request, fully built (URL, headers, body).
	// Follow-up requests inherit its headers.
	Request *http.Request
	// BaseURL is the product base including any gateway prefix. Confluence's
	// root-absolute next reference is concatenated onto it (spec §2.2).
	BaseURL string
	// Product names the product for error normalisation (spec §6).
	Product string
	// Allowlist is consulted for every page URL before the request goes out,
	// which matters for Bitbucket's absolute next links (spec §5).
	Allowlist transport.HostChecker
	// Auth signs every request, including the follow-ups.
	Auth auth.Authenticator
	// LoginCommand is the login that re-authenticates this context and
	// product, passed to APIError.ApplyLoginHint. Only the caller knows
	// which provider the credential came from, so only the caller can
	// spell it (final review X-5).
	LoginCommand string

	// MaxPages caps the number of pages fetched; 0 means DefaultMaxPages.
	// MaxPagesExplicit records whether the user chose the value, which
	// decides between exit 0 with a warning and exit 1 (spec §5).
	MaxPages         int
	MaxPagesExplicit bool

	// Slurp emits the complete page objects instead of the merged items
	// (spec §3.2). For the bare-array adapter the page object is the array
	// itself, so the result is an array of arrays.
	Slurp bool
	// Indent renders the output array over multiple lines (stdout is a TTY).
	Indent bool

	// Out receives the JSON array. Required.
	Out io.Writer
	// Warnf reports truncation and other diagnostics; it must write to
	// stderr so stdout stays machine-readable (spec §3.3).
	Warnf func(format string, args ...any)

	// Filter, when non-nil, switches the run to the buffered branch: the
	// complete harvested array is handed to it and its output is written
	// instead. --jq and --template need a closed document, so streaming is
	// off for them (spec §3.2). The promise that nothing harvested is
	// discarded holds here too.
	Filter func(document []byte) ([]byte, error)

	// DefaultLimitError, when set, replaces the default "pass --max-pages
	// to raise it" message for the case where the *default* page limit
	// (not an explicit one) is reached with a further page pending. The
	// default message names a flag (--max-pages) that only `atl api`
	// exposes; a caller with no such flag of its own (the convenience
	// commands, internal/cmd/convenience.go) sets this to point at the
	// escape hatch that actually exists for it instead of a dead end
	// (task 11 review, I-3). Receives the limit and the item count
	// harvested so far.
	DefaultLimitError func(limit, harvested int) error
}

// Paginate runs a paginated request to completion and writes a single JSON
// array to opts.Out. The returned error carries the exit code (spec §3.4);
// a nil error means the run finished regularly.
//
// The order of the per-page checks is prescribed by spec §5 and every step
// of it was a review finding at some point:
//
//  1. Choose the adapter from page one; no match is exit 1, because a
//     silent single-page harvest is indistinguishable from a complete one.
//  2. Collect and emit the items.
//  3. isLast == true ends the run — before any cursor comparison, so
//     Jira's documented repeated-token bug cannot turn a complete harvest
//     into a loop-guard failure.
//  4. An empty page ends the run for the offset adapters, before the page
//     size and loop-guard checks: a too-high total (the server counted
//     items that permission filtering then removed) must not report a
//     complete result as truncated.
//  5. No cursor for the cursor adapters 2-4 is the regular end.
//  6. A short page ends the run for the offset adapters. total never
//     terminates: the swagger gives it three contradictory meanings.
//  7. Loop guard — but the pages already harvested are still emitted as a
//     valid array.
//  8. The page limit, which only applies when a further page exists.
func Paginate(ctx context.Context, opts PaginateOptions) error {
	if opts.MaxPages <= 0 {
		opts.MaxPages = DefaultMaxPages
	}
	if opts.Warnf == nil {
		opts.Warnf = func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }
	}
	if opts.Out == nil {
		return exitcode.NewError(fmt.Errorf("paginate: no output writer"))
	}
	if opts.Request == nil || opts.Client == nil {
		return exitcode.NewError(fmt.Errorf("paginate: no request or client"))
	}

	out := newEmitter(opts)
	err := paginateInto(ctx, opts, out)
	// The emitter is closed on every path, including every failure: stdout
	// must be a parseable, closed array under all circumstances, and the
	// harvest must survive a loop guard, a page limit or a mid-run HTTP
	// error (spec §5).
	closeErr := out.close()
	if err != nil {
		return err
	}
	return closeErr
}

func paginateInto(ctx context.Context, opts PaginateOptions, out emitter) error {
	var adapter Adapter
	req := opts.Request
	seen := map[string]bool{requestSignature(req.Method, req.URL.String(), requestBody(req)): true}
	harvested := 0

	for page := 1; ; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkHost(opts.Allowlist, req.URL); err != nil {
			return err
		}
		resp, body, err := doPage(ctx, opts, req)
		if err != nil {
			return err
		}
		if resp.StatusCode >= 400 {
			return NormalizeError(opts.Product, resp, body).ApplyLoginHint(opts.LoginCommand)
		}

		if page == 1 {
			adapter, err = SelectAdapterWithBase(body, opts.BaseURL)
			if err != nil {
				return err
			}
		}
		items, err := adapter.Items(body)
		if err != nil {
			return exitcode.NewError(err)
		}
		harvested += len(items)

		if opts.Slurp {
			err = out.emit([]json.RawMessage{json.RawMessage(body)})
		} else {
			err = out.emit(items)
		}
		if err != nil {
			return exitcode.NewError(err)
		}

		warnIfPastTotal(opts, body, harvested)

		// (3) the explicit end signal, ahead of everything else.
		if isLastTrue(body) {
			return nil
		}

		offset, isOffset := adapter.(offsetStyle)

		// (4) an empty page ends an offset run, before any size or guard check.
		if isOffset && len(items) == 0 {
			return nil
		}

		next, err := adapter.Next(req, resp, body)
		if err != nil {
			return exitcode.NewError(err)
		}
		// (5) no cursor: the regular end for adapters 2-4. The offset
		// adapters never return nil here — they have no cursor to miss, and
		// treating a missing nextPage as the end would deliver 50 of 250
		// comments without a word (spec §5).
		if next == nil {
			return nil
		}

		// (6) a short page ends an offset run.
		if isOffset && offset.shortPage(req, body, items) {
			warnIfShortPageContradictsEnvelope(opts, body, len(items))
			return nil
		}

		// (7) loop guard. Both halves are needed: the signature catches a
		// repeated cursor (the documented Jira bug) and a startAt that
		// stands still, and the monotonicity check catches a startAt that
		// moves backwards, which is a fresh signature every time.
		sig := requestSignature(next.Method, next.URL, next.Body)
		if seen[sig] {
			return loopGuardError(harvested)
		}
		nextReq, err := buildNextRequest(ctx, opts, req, next)
		if err != nil {
			return exitcode.NewError(err)
		}
		if isOffset {
			prevAt, _ := offset.startAtOf(req)
			nextAt, _ := offset.startAtOf(nextReq)
			if nextAt <= prevAt {
				return loopGuardError(harvested)
			}
		}
		seen[sig] = true

		// (8) the limit, which only bites because a further page exists.
		if page >= opts.MaxPages {
			if opts.MaxPagesExplicit {
				opts.Warnf("atl: stopped after %d pages (--max-pages); the result is truncated", opts.MaxPages)
				return nil
			}
			if opts.DefaultLimitError != nil {
				return opts.DefaultLimitError(opts.MaxPages, harvested)
			}
			return exitcode.NewError(fmt.Errorf("stopped after %d pages, the default limit, and more pages are available: pass --max-pages to raise it (the %d items fetched so far are on stdout)", opts.MaxPages, harvested))
		}

		req = nextReq
	}
}

func loopGuardError(harvested int) error {
	return exitcode.NewError(fmt.Errorf("pagination is not making progress: the server repeated a page reference (a known Jira nextPageToken bug); stopping — the %d items harvested so far are on stdout", harvested))
}

// warnIfShortPageContradictsEnvelope reports the one case in which §5's
// accepted trade-off may actually be costing data: the run stops at a short
// page while the envelope itself says there is more (isLast: false). §5
// terminates offset runs at the first short page because total cannot be
// trusted, and accepts that an endpoint returning a short page for another
// reason — permission filtering removing elements after they were counted —
// ends the run early (V-10). That risk was a footnote nobody could observe;
// this makes it a line on stderr from real runs, which is how it will
// actually be settled. The exit code stays 0: the trade-off is deliberate,
// and turning it into a failure would break every legitimate run.
//
// Only isLast == false is checked, deliberately. The "isLast is present and
// harvested < total" case the review also mentioned cannot be reached here:
// isLast == true ends the run at check (3), before this branch, and the
// PageOf* family that lacks isLast is exactly the family whose total means
// the page length — warning there would fire on every multi-page run.
func warnIfShortPageContradictsEnvelope(opts PaginateOptions, body []byte, got int) {
	obj, ok := decodeObject(body)
	if !ok {
		return
	}
	if isLast, present := objBool(obj, "isLast"); !present || isLast {
		return
	}
	size, _ := objInt(obj, "maxResults")
	opts.Warnf("atl: stopping at a short page (%d of %d items) although the response says isLast: false; if results are missing, the endpoint filtered items after counting them (spec §5, V-10)", got, size)
}

// warnIfPastTotal reports a harvest larger than the page's total, but only
// when the response carries isLast. Only in the PageBean family is total
// documented (and live-verified) as the grand total; for PageOfWorklogs and
// PageOfChangelogs the swagger calls it the number of results on the page,
// so warning there would fire on every multi-page run and teach users to
// ignore the message (spec §5).
func warnIfPastTotal(opts PaginateOptions, body []byte, harvested int) {
	obj, ok := decodeObject(body)
	if !ok {
		return
	}
	if _, hasIsLast := obj["isLast"]; !hasIsLast {
		return
	}
	total, ok := objInt(obj, "total")
	if !ok || harvested <= total {
		return
	}
	opts.Warnf("atl: fetched %d items but the server reported a total of %d; continuing", harvested, total)
}

// checkHost refuses a page URL whose host is not on the allowlist before
// the request goes out. The transport enforces the same rule, but only for
// requests that already carry an Authorization header; a Bitbucket next
// link pointing at a foreign host must be refused outright (spec §5).
func checkHost(allowlist transport.HostChecker, u *url.URL) error {
	if allowlist == nil {
		return exitcode.NewError(fmt.Errorf("refusing to request %q: no host allowlist configured", u.Hostname()))
	}
	if !allowlist.Allows(u.Hostname()) {
		return exitcode.NewError(fmt.Errorf("refusing to follow the next page to %q: the host is not on the allowlist", u.Hostname()))
	}
	return nil
}

func doPage(ctx context.Context, opts PaginateOptions, req *http.Request) (*http.Response, []byte, error) {
	resp, err := opts.Client.Do(req.WithContext(ctx))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	return resp, body, nil
}

// buildNextRequest turns a NextRequest into a real request carrying the
// original request's headers and credential.
func buildNextRequest(ctx context.Context, opts PaginateOptions, prev *http.Request, next *NextRequest) (*http.Request, error) {
	var body io.Reader
	if len(next.Body) > 0 {
		body = bytes.NewReader(next.Body)
	}
	req, err := http.NewRequestWithContext(ctx, next.Method, next.URL, body)
	if err != nil {
		return nil, err
	}
	for k, v := range prev.Header {
		req.Header[k] = append([]string(nil), v...)
	}
	if opts.Auth != nil {
		if err := opts.Auth.Apply(req); err != nil {
			return nil, err
		}
	}
	return req, nil
}

func requestSignature(method, rawURL string, body []byte) string {
	return method + " " + rawURL + " " + string(body)
}

// ---------------------------------------------------------------------------
// output
// ---------------------------------------------------------------------------

// emitter writes the result array. Two implementations exist because §3.2
// and §5 promise different things for the two branches: without a filter
// the array is streamed (the opening bracket appears once the first page
// arrived, and the array is closed properly even on failure), with --jq or
// --template it is buffered, because jq needs a closed document.
type emitter interface {
	emit(values []json.RawMessage) error
	close() error
}

func newEmitter(opts PaginateOptions) emitter {
	if opts.Filter != nil {
		return &bufferEmitter{out: opts.Out, filter: opts.Filter, indent: opts.Indent}
	}
	return &streamEmitter{out: opts.Out, indent: opts.Indent}
}

type streamEmitter struct {
	out    io.Writer
	indent bool
	opened bool
	wrote  bool
	err    error
}

func (e *streamEmitter) emit(values []json.RawMessage) error {
	if e.err != nil {
		return e.err
	}
	if !e.opened {
		// The opening bracket waits for the first successful page, so a
		// run that fails before any data writes nothing at all (spec §5).
		e.opened = true
		e.write("[")
	}
	for _, v := range values {
		if e.wrote {
			e.write(",")
		}
		if e.indent {
			e.write("\n  ")
			e.write(indentValue(v, "  "))
		} else {
			e.write(string(v))
		}
		e.wrote = true
	}
	return e.err
}

func (e *streamEmitter) close() error {
	if !e.opened {
		return e.err
	}
	if e.indent && e.wrote {
		e.write("\n")
	}
	e.write("]\n")
	return e.err
}

func (e *streamEmitter) write(s string) {
	if e.err != nil {
		return
	}
	if _, err := io.WriteString(e.out, s); err != nil {
		e.err = err
	}
}

type bufferEmitter struct {
	out    io.Writer
	filter func([]byte) ([]byte, error)
	indent bool
	values []json.RawMessage
}

func (e *bufferEmitter) emit(values []json.RawMessage) error {
	e.values = append(e.values, values...)
	return nil
}

func (e *bufferEmitter) close() error {
	doc := buildArray(e.values, false)
	filtered, err := e.filter(doc)
	if err != nil {
		return err
	}
	_, err = e.out.Write(filtered)
	return err
}

func buildArray(values []json.RawMessage, indent bool) []byte {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, v := range values {
		if i > 0 {
			b.WriteByte(',')
		}
		if indent {
			b.WriteString("\n  ")
			b.WriteString(indentValue(v, "  "))
		} else {
			b.Write(v)
		}
	}
	if indent && len(values) > 0 {
		b.WriteByte('\n')
	}
	b.WriteByte(']')
	return b.Bytes()
}

// indentValue re-indents one array element so a streamed array is readable
// at a terminal. A value that cannot be re-indented is written through
// unchanged rather than dropped.
func indentValue(v json.RawMessage, prefix string) string {
	var b bytes.Buffer
	if err := json.Indent(&b, v, prefix, "  "); err != nil {
		return string(v)
	}
	return b.String()
}
