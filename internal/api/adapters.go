package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// NextRequest describes the request that fetches the following page. It is
// not always just a URL: on Jira's POST search path the next page is the
// same endpoint with a changed request body (spec §5).
type NextRequest struct {
	Method string
	URL    string          // already absolute, joined onto the base by concatenation (§2.2)
	Body   json.RawMessage // nil for GET
}

// Adapter is one of the five pagination shapes from §5. An adapter is
// chosen exactly once, from page one, and then holds for the whole run:
// the *last* page of any pagination carries no cursor by nature, so
// re-detecting per page would fail on the last page of every complete run.
type Adapter interface {
	// Name identifies the adapter in errors and tests.
	Name() string
	// Detect reports whether body's envelope matches this adapter. It looks
	// at the envelope only, never at the presence of a cursor: a cursor is
	// absent whenever the first page is also the last, and for every empty
	// result (spec §5).
	Detect(body []byte) bool
	// Items extracts this page's elements. A missing expected field is an
	// error, never an empty harvest (spec §5).
	Items(body []byte) ([]json.RawMessage, error)
	// Next describes the following request, or nil when there is none. For
	// the cursor-based adapters 2-4 a nil result is the regular end of the
	// run; the offset adapters 0 and 1 terminate on their own condition
	// (empty or short page) instead, which Paginate evaluates.
	Next(prev *http.Request, resp *http.Response, body []byte) (*NextRequest, error)
}

// BaseAware is implemented by adapters whose next-page reference is
// root-absolute and therefore has to be joined onto the base URL. Paginate
// calls SetBase before the run; SelectAdapterWithBase does it for callers
// that select an adapter themselves.
type BaseAware interface {
	SetBase(base string)
}

// initializer is implemented by adapters that need to derive state from
// page one — currently only the offset adapter, whose item field and
// fallback page size are fixed at selection time.
type initializer interface {
	initialize(body []byte) error
}

// offsetStyle marks the two offset-based adapters (0 and 1). They never
// signal the end by omitting a cursor — they have none — so Paginate needs
// their own termination rule instead (spec §5).
type offsetStyle interface {
	// shortPage reports whether this page is shorter than the page size in
	// effect, which for adapters 0 and 1 is the end of the run.
	shortPage(prev *http.Request, body []byte, items []json.RawMessage) bool
	// startAtOf returns the offset a request carries, used by the loop
	// guard to insist that startAt grows strictly monotonically.
	startAtOf(req *http.Request) (int, bool)
}

// SelectAdapter picks the adapter for a run from its first page. The rules
// are evaluated in a fixed order and the first match wins (spec §5); the
// order is load-bearing, see adapterOrder.
func SelectAdapter(body []byte) (Adapter, error) {
	return SelectAdapterWithBase(body, "")
}

// SelectAdapterWithBase is SelectAdapter plus the base URL needed by
// adapters whose next reference is root-absolute (Confluence, §2.2).
func SelectAdapterWithBase(body []byte, base string) (Adapter, error) {
	if !json.Valid(body) {
		return nil, exitcode.NewError(fmt.Errorf("response body is not JSON, so --paginate cannot find the items; use --jq or drop --paginate"))
	}
	for _, a := range adapterOrder() {
		if !a.Detect(body) {
			continue
		}
		if b, ok := a.(BaseAware); ok {
			b.SetBase(base)
		}
		if i, ok := a.(initializer); ok {
			if err := i.initialize(body); err != nil {
				return nil, err
			}
		}
		return a, nil
	}
	return nil, exitcode.NewError(fmt.Errorf("cannot paginate: the response matches none of the known page shapes (%s); use --jq to extract what you need, or drop --paginate",
		strings.Join(adapterNames(), ", ")))
}

// adapterOrder returns fresh adapter instances in detection order. The
// order matters and is not an implementation detail (spec §5):
// PageBeanProject carries isLast *and* values, satisfying the offset rule
// and, under a naive reading, the cursor rule as well. Offset is therefore
// checked first, and the cursor rule additionally insists on `issues`, so
// the case is closed from both sides.
func adapterOrder() []Adapter {
	return []Adapter{
		&bareArrayAdapter{},
		&offsetAdapter{},
		&cursorAdapter{},
		&confluenceAdapter{},
		&bitbucketAdapter{},
	}
}

func adapterNames() []string {
	var names []string
	for _, a := range adapterOrder() {
		names = append(names, a.Name())
	}
	return names
}

// ---------------------------------------------------------------------------
// Adapter 0: Jira bare array
// ---------------------------------------------------------------------------

// bareArrayAdapter handles the eight Jira user endpoints that answer with a
// naked JSON array and no envelope at all (spec §2.3). There is no
// maxResults in the response to lean on, so the page size comes from the
// request, falling back to the length of page one.
type bareArrayAdapter struct {
	firstPageLen int
}

func (a *bareArrayAdapter) Name() string { return "jira-bare-array" }

func (a *bareArrayAdapter) Detect(body []byte) bool { return isJSONArray(body) }

func (a *bareArrayAdapter) initialize(body []byte) error {
	items, err := a.Items(body)
	if err != nil {
		return err
	}
	a.firstPageLen = len(items)
	return nil
}

func (a *bareArrayAdapter) Items(body []byte) ([]json.RawMessage, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, fmt.Errorf("decoding array response: %w", err)
	}
	return items, nil
}

// pageSize is the request's maxResults, or the length of page one when the
// request did not ask for one. Adapter 0 is the single case where the
// requested value is authoritative, because a bare array echoes nothing
// back (spec §5).
func (a *bareArrayAdapter) pageSize(prev *http.Request) int {
	if n, ok := queryInt(prev, "maxResults"); ok {
		return n
	}
	return a.firstPageLen
}

func (a *bareArrayAdapter) shortPage(prev *http.Request, _ []byte, items []json.RawMessage) bool {
	size := a.pageSize(prev)
	return size > 0 && len(items) < size
}

func (a *bareArrayAdapter) startAtOf(req *http.Request) (int, bool) {
	n, ok := queryInt(req, "startAt")
	if !ok {
		return 0, true
	}
	return n, true
}

func (a *bareArrayAdapter) Next(prev *http.Request, _ *http.Response, _ []byte) (*NextRequest, error) {
	startAt, _ := a.startAtOf(prev)
	return withQueryInt(prev, "startAt", startAt+a.pageSize(prev)), nil
}

// ---------------------------------------------------------------------------
// Adapter 1: Jira offset (PageBean and the PageOf* family)
// ---------------------------------------------------------------------------

// offsetAdapter handles startAt/maxResults/total envelopes, with or without
// isLast. Two rules here are the result of live measurements rather than
// taste (spec §5):
//
//   - The step is the maxResults *echoed in the response*, never the
//     requested one: Jira caps maxResults server-side (a request for 500
//     comes back as 100), so stepping by the requested value would skip
//     items, and comparing the page length against it would make a full
//     page look short and truncate the run after page one.
//   - total never terminates anything: the swagger describes it three
//     contradictory ways (per-page, returned-count, all-pages), so the run
//     ends at a short or empty page, which is correct under all three.
type offsetAdapter struct {
	itemField       string
	firstMaxResults int
	hasFirstMax     bool
}

func (a *offsetAdapter) Name() string { return "jira-offset" }

func (a *offsetAdapter) Detect(body []byte) bool {
	obj, ok := decodeObject(body)
	if !ok {
		return false
	}
	return has(obj, "startAt") && has(obj, "maxResults") && has(obj, "total")
}

func (a *offsetAdapter) initialize(body []byte) error {
	obj, _ := decodeObject(body)
	field, err := discoverItemField(obj)
	if err != nil {
		return err
	}
	a.itemField = field
	if n, ok := objInt(obj, "maxResults"); ok {
		a.firstMaxResults, a.hasFirstMax = n, true
	}
	return nil
}

func (a *offsetAdapter) Items(body []byte) ([]json.RawMessage, error) {
	obj, ok := decodeObject(body)
	if !ok {
		return nil, fmt.Errorf("expected a JSON object, got something else")
	}
	return arrayField(obj, a.itemField)
}

// step is the offset increment and the yardstick for "short page". The
// order — response, then request, then page one — is the order §5
// prescribes; the page-one value is guaranteed to exist because maxResults
// is part of this adapter's detection rule.
func (a *offsetAdapter) step(prev *http.Request, body []byte) int {
	if obj, ok := decodeObject(body); ok {
		if n, ok := objInt(obj, "maxResults"); ok {
			return n
		}
	}
	if n, ok := queryInt(prev, "maxResults"); ok {
		return n
	}
	if a.hasFirstMax {
		return a.firstMaxResults
	}
	return 0
}

func (a *offsetAdapter) shortPage(prev *http.Request, body []byte, items []json.RawMessage) bool {
	size := a.step(prev, body)
	return size > 0 && len(items) < size
}

func (a *offsetAdapter) startAtOf(req *http.Request) (int, bool) {
	n, ok := queryInt(req, "startAt")
	if !ok {
		return 0, true
	}
	return n, true
}

func (a *offsetAdapter) Next(prev *http.Request, _ *http.Response, body []byte) (*NextRequest, error) {
	startAt := 0
	if obj, ok := decodeObject(body); ok {
		if n, ok := objInt(obj, "startAt"); ok {
			startAt = n
		}
	} else if n, ok := queryInt(prev, "startAt"); ok {
		startAt = n
	}
	return withQueryInt(prev, "startAt", startAt+a.step(prev, body)), nil
}

// itemMetaFields are the envelope's own fields, excluded from the search
// for the item field. next/prev/self are here because some envelopes carry
// them as links rather than as results.
var itemMetaFields = map[string]bool{
	"startAt": true, "maxResults": true, "total": true, "isLast": true,
	"nextPage": true, "prev": true, "next": true, "self": true,
}

// itemFieldPreference breaks a tie when an envelope carries more than one
// array field. Every entry is a documented case from the Jira swagger
// (§5): WorkflowSearchResponse carries statuses next to values, and
// PageOfCreateMetaIssueTypes carries createMetaIssueType next to
// issueTypes.
var itemFieldPreference = []string{
	"values", "results", "issues", "comments", "worklogs", "histories", "dashboards", "issueTypes",
}

// discoverItemField implements the four-stage rule from §5. A plain
// enumeration would break on every endpoint that invents a new name, and
// pure discovery would break on the envelopes that carry two array fields;
// guessing is worse than aborting, so stage 4 fails and names what it saw.
func discoverItemField(obj map[string]json.RawMessage) (string, error) {
	var candidates []string
	for k, v := range obj {
		if itemMetaFields[k] {
			continue
		}
		if isJSONArray(v) {
			candidates = append(candidates, k)
		}
	}
	sort.Strings(candidates) // deterministic error messages
	switch len(candidates) {
	case 0:
		return "", exitcode.NewError(fmt.Errorf("cannot paginate: the response has startAt/maxResults/total but no array field to collect; use --jq to extract what you need, or drop --paginate"))
	case 1:
		return candidates[0], nil
	}
	for _, pref := range itemFieldPreference {
		for _, c := range candidates {
			if c == pref {
				return c, nil
			}
		}
	}
	return "", exitcode.NewError(fmt.Errorf("cannot paginate: the response carries several array fields (%s) and none is a known items field; use --jq to pick one, or drop --paginate",
		strings.Join(candidates, ", ")))
}

// ---------------------------------------------------------------------------
// Adapter 2: Jira cursor (/rest/api/3/search/jql, GET and POST)
// ---------------------------------------------------------------------------

// cursorAdapter handles nextPageToken/isLast envelopes. On the POST search
// path the cursor belongs in the request *body*, not in the URL (spec
// §2.3) — the method and URL stay exactly as they were.
type cursorAdapter struct{}

func (a *cursorAdapter) Name() string { return "jira-cursor" }

func (a *cursorAdapter) Detect(body []byte) bool {
	obj, ok := decodeObject(body)
	if !ok {
		return false
	}
	return has(obj, "issues") && (has(obj, "nextPageToken") || has(obj, "isLast"))
}

func (a *cursorAdapter) Items(body []byte) ([]json.RawMessage, error) {
	obj, ok := decodeObject(body)
	if !ok {
		return nil, fmt.Errorf("expected a JSON object, got something else")
	}
	return arrayField(obj, "issues")
}

func (a *cursorAdapter) Next(prev *http.Request, _ *http.Response, body []byte) (*NextRequest, error) {
	obj, ok := decodeObject(body)
	if !ok {
		return nil, nil
	}
	token, _ := objString(obj, "nextPageToken")
	if token == "" {
		return nil, nil
	}
	if prev.Method != http.MethodGet && prev.Method != http.MethodHead {
		next, err := withBodyField(prev, "nextPageToken", token)
		if err != nil {
			return nil, err
		}
		return next, nil
	}
	return withQueryString(prev, "nextPageToken", token), nil
}

// ---------------------------------------------------------------------------
// Adapter 3: Confluence v2
// ---------------------------------------------------------------------------

// confluenceAdapter handles the v2 endpoints, whose next reference is
// root-absolute and appears both in the Link header and under _links.next.
type confluenceAdapter struct{ base string }

func (a *confluenceAdapter) Name() string { return "confluence" }

func (a *confluenceAdapter) SetBase(base string) { a.base = base }

func (a *confluenceAdapter) Detect(body []byte) bool {
	obj, ok := decodeObject(body)
	if !ok {
		return false
	}
	return has(obj, "results")
}

func (a *confluenceAdapter) Items(body []byte) ([]json.RawMessage, error) {
	obj, ok := decodeObject(body)
	if !ok {
		return nil, fmt.Errorf("expected a JSON object, got something else")
	}
	return arrayField(obj, "results")
}

func (a *confluenceAdapter) Next(prev *http.Request, resp *http.Response, body []byte) (*NextRequest, error) {
	ref := ""
	if resp != nil {
		ref = linkHeaderRel(resp.Header.Get("Link"), "next")
	}
	if ref == "" {
		if obj, ok := decodeObject(body); ok {
			if links, ok := decodeObject(obj["_links"]); ok {
				ref, _ = objString(links, "next")
			}
		}
	}
	if ref == "" {
		return nil, nil
	}
	target, err := a.join(prev, ref)
	if err != nil {
		return nil, err
	}
	return &NextRequest{Method: http.MethodGet, URL: target}, nil
}

// join turns Confluence's root-absolute reference into an absolute URL by
// *concatenation* — deliberately not url.URL.ResolveReference (spec §2.2,
// §5). Under the gateway base https://api.atlassian.com/ex/confluence/{id}
// RFC 3986 resolution would replace the whole path and silently drop the
// /ex/confluence/{id} prefix, so every follow-up page would 404 against a
// path that never existed.
func (a *confluenceAdapter) join(prev *http.Request, ref string) (string, error) {
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref, nil
	}
	base := strings.TrimSuffix(a.base, "/")
	if base == "" && prev != nil && prev.URL != nil {
		// No base configured (SelectAdapter without one): the origin of the
		// previous request is the closest safe answer, and it is correct
		// whenever no gateway prefix is in play.
		base = prev.URL.Scheme + "://" + prev.URL.Host
	}
	if base == "" {
		return "", fmt.Errorf("cannot resolve the next page reference %q without a base URL", ref)
	}
	if !strings.HasPrefix(ref, "/") {
		// §5 sanctions absolute and root-absolute references only, because
		// concatenation is the only join that preserves the gateway prefix.
		// Anything else — a bare "?cursor=x", a "../pages" — has no
		// concatenation-based reading: prefixing a slash would invent the
		// path https://host/?cursor=x and present it as correct. Fail
		// instead; a wrong URL that looks right is worse than an error.
		return "", fmt.Errorf("next page reference %q is neither absolute nor root-absolute: refusing to guess what it resolves to", ref)
	}
	return base + ref, nil
}

// linkHeaderRel extracts the target of the given rel from an RFC 8288 Link
// header value, e.g. `</wiki/api/v2/pages?cursor=x>; rel="next"`.
func linkHeaderRel(header, rel string) string {
	for _, part := range strings.Split(header, ",") {
		segments := strings.Split(part, ";")
		if len(segments) < 2 {
			continue
		}
		target := strings.TrimSpace(segments[0])
		if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
			continue
		}
		for _, param := range segments[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok || strings.TrimSpace(k) != "rel" {
				continue
			}
			if strings.Trim(strings.TrimSpace(v), `"`) == rel {
				return target[1 : len(target)-1]
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Adapter 4: Bitbucket
// ---------------------------------------------------------------------------

// bitbucketAdapter handles the 2.0 endpoints. Detection insists on one of
// page/pagelen/size next to values, because values alone is also the item
// field of the Jira PageBean family.
type bitbucketAdapter struct{}

func (a *bitbucketAdapter) Name() string { return "bitbucket" }

func (a *bitbucketAdapter) Detect(body []byte) bool {
	obj, ok := decodeObject(body)
	if !ok {
		return false
	}
	return has(obj, "values") && (has(obj, "page") || has(obj, "pagelen") || has(obj, "size"))
}

func (a *bitbucketAdapter) Items(body []byte) ([]json.RawMessage, error) {
	obj, ok := decodeObject(body)
	if !ok {
		return nil, fmt.Errorf("expected a JSON object, got something else")
	}
	return arrayField(obj, "values")
}

func (a *bitbucketAdapter) Next(_ *http.Request, _ *http.Response, body []byte) (*NextRequest, error) {
	obj, ok := decodeObject(body)
	if !ok {
		return nil, nil
	}
	next, _ := objString(obj, "next")
	if next == "" {
		return nil, nil
	}
	// Absolute by contract. The host is checked against the allowlist by
	// Paginate before the request goes out (spec §5).
	return &NextRequest{Method: http.MethodGet, URL: next}, nil
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

func isJSONArray(body []byte) bool {
	for _, b := range body {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case '[':
			return true
		default:
			return false
		}
	}
	return false
}

func decodeObject(body []byte) (map[string]json.RawMessage, bool) {
	if len(body) == 0 {
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func has(obj map[string]json.RawMessage, key string) bool {
	_, ok := obj[key]
	return ok
}

func arrayField(obj map[string]json.RawMessage, field string) ([]json.RawMessage, error) {
	raw, ok := obj[field]
	if !ok {
		return nil, fmt.Errorf("response has no %q field: the page shape changed mid-run", field)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("field %q is not an array: %w", field, err)
	}
	return items, nil
}

func objInt(obj map[string]json.RawMessage, key string) (int, bool) {
	raw, ok := obj[key]
	if !ok {
		return 0, false
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	i, err := strconv.Atoi(n.String())
	if err != nil {
		return 0, false
	}
	return i, true
}

func objString(obj map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := obj[key]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func objBool(obj map[string]json.RawMessage, key string) (bool, bool) {
	raw, ok := obj[key]
	if !ok {
		return false, false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, false
	}
	return b, true
}

// isLastTrue reports whether the page carries an explicit end-of-run
// signal. It is checked before cursor comparison and before the loop guard
// (spec §5), so Jira's documented repeated-nextPageToken bug cannot turn a
// complete harvest into a loop-guard failure.
func isLastTrue(body []byte) bool {
	obj, ok := decodeObject(body)
	if !ok {
		return false
	}
	v, ok := objBool(obj, "isLast")
	return ok && v
}

func queryInt(req *http.Request, key string) (int, bool) {
	if req == nil || req.URL == nil {
		return 0, false
	}
	raw := req.URL.Query().Get(key)
	if raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return n, true
}

// withQueryInt copies prev's method and URL, replacing one integer query
// parameter. Everything else about the request — path, other parameters —
// is preserved, because an offset endpoint's filters live there.
func withQueryInt(prev *http.Request, key string, value int) *NextRequest {
	return withQueryString(prev, key, strconv.Itoa(value))
}

func withQueryString(prev *http.Request, key, value string) *NextRequest {
	u := *prev.URL
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	next := &NextRequest{Method: prev.Method, URL: u.String()}
	if body := requestBody(prev); len(body) > 0 {
		next.Body = body
	}
	return next
}

// withBodyField builds the follow-up request for Jira's POST search path:
// same method, same URL, and the previous body with one field replaced.
func withBodyField(prev *http.Request, key, value string) (*NextRequest, error) {
	obj := map[string]json.RawMessage{}
	if body := requestBody(prev); len(body) > 0 {
		if decoded, ok := decodeObject(body); ok {
			obj = decoded
		} else {
			return nil, fmt.Errorf("cannot page a POST whose body is not a JSON object")
		}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	obj[key] = encoded
	merged, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return &NextRequest{Method: prev.Method, URL: prev.URL.String(), Body: merged}, nil
}

// requestBody re-reads a request's body via GetBody, which every request
// Paginate builds carries (http.NewRequest sets it for a *bytes.Reader).
// Reading req.Body directly would consume the copy the transport already
// sent.
func requestBody(req *http.Request) []byte {
	if req == nil || req.GetBody == nil {
		return nil
	}
	rc, err := req.GetBody()
	if err != nil || rc == nil {
		return nil
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return nil
	}
	return b
}

// ensure the compile-time contracts hold.
var (
	_ Adapter     = (*bareArrayAdapter)(nil)
	_ Adapter     = (*offsetAdapter)(nil)
	_ Adapter     = (*cursorAdapter)(nil)
	_ Adapter     = (*confluenceAdapter)(nil)
	_ Adapter     = (*bitbucketAdapter)(nil)
	_ offsetStyle = (*bareArrayAdapter)(nil)
	_ offsetStyle = (*offsetAdapter)(nil)
	_ BaseAware   = (*confluenceAdapter)(nil)
	_ initializer = (*bareArrayAdapter)(nil)
	_ initializer = (*offsetAdapter)(nil)
)
