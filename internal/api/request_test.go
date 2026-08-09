package api

import (
	"net/url"
	"strings"
	"testing"
)

func TestFieldSemanticsMatchGH(t *testing.T) {
	// gh: -F/--field is TYPED, -f/--raw-field is a STRING. Getting this
	// backwards sends {"maxResults":"50"} and destroys the whole reason for
	// mirroring gh (spec §3.2).
	var f Fields
	if err := f.AddTyped("maxResults=50"); err != nil {
		t.Fatal(err)
	}
	if err := f.AddRaw("jql=project = ABC"); err != nil {
		t.Fatal(err)
	}
	got, err := f.JSON()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"jql":"project = ABC","maxResults":50}`
	if string(got) != want {
		t.Fatalf("JSON = %s, want %s", got, want)
	}
}

// TestFieldRawNumberStaysString is the mutation-detecting half of the rule
// above: TestFieldSemanticsMatchGH would still pass if AddRaw happened to
// type its value, because "project = ABC" is a string under either
// implementation. Only a numeric literal passed to -f distinguishes them.
func TestFieldRawNumberStaysString(t *testing.T) {
	var f Fields
	if err := f.AddRaw("maxResults=50"); err != nil {
		t.Fatal(err)
	}
	got, err := f.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"maxResults":"50"}` {
		t.Fatalf("JSON = %s, want {\"maxResults\":\"50\"}", got)
	}
}

func TestFieldTypedRecognisesBoolNullAndString(t *testing.T) {
	var f Fields
	mustAdd(t, f.AddTyped("a=true"))
	mustAdd(t, f.AddTyped("b=null"))
	mustAdd(t, f.AddTyped("c=hello"))
	got, err := f.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":true,"b":null,"c":"hello"}` {
		t.Fatalf("JSON = %s", got)
	}
}

func TestFieldTypedNumberFormatsArePreserved(t *testing.T) {
	var f Fields
	mustAdd(t, f.AddTyped("i=50"))
	mustAdd(t, f.AddTyped("neg=-7"))
	mustAdd(t, f.AddTyped("fl=1.50"))
	mustAdd(t, f.AddTyped("exp=1e3"))
	// Not JSON numbers: these must stay strings rather than be coerced by a
	// permissive parser (strconv.ParseFloat accepts all three).
	mustAdd(t, f.AddTyped("hex=0x10"))
	mustAdd(t, f.AddTyped("inf=Inf"))
	mustAdd(t, f.AddTyped("lead=050"))
	got, err := f.JSON()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"exp":1e3,"fl":1.50,"hex":"0x10","i":50,"inf":"Inf","lead":"050","neg":-7}`
	if string(got) != want {
		t.Fatalf("JSON = %s, want %s", got, want)
	}
}

func TestFieldArraySyntax(t *testing.T) {
	var f Fields
	mustAdd(t, f.AddTyped("fields[]=summary"))
	mustAdd(t, f.AddTyped("fields[]=status"))
	got, err := f.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"fields":["summary","status"]}` {
		t.Fatalf("JSON = %s", got)
	}
}

func TestFieldNestedObjectSyntax(t *testing.T) {
	var f Fields
	mustAdd(t, f.AddTyped("page[size]=25"))
	mustAdd(t, f.AddRaw("page[after]=abc"))
	got, err := f.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"page":{"after":"abc","size":25}}` {
		t.Fatalf("JSON = %s", got)
	}
}

func TestFieldWithoutEqualsIsAnError(t *testing.T) {
	var f Fields
	if err := f.AddTyped("maxResults"); err == nil {
		t.Fatal("a field without '=' must be rejected, not silently ignored")
	}
	if err := f.AddRaw("=value"); err == nil {
		t.Fatal("a field with an empty key must be rejected")
	}
}

func TestFieldConflictingShapesAreRejected(t *testing.T) {
	var f Fields
	mustAdd(t, f.AddTyped("fields[]=summary"))
	if err := f.AddTyped("fields=status"); err == nil {
		t.Fatal("using the same key as both an array and a scalar must be rejected")
	}
}

func TestFieldQueryEncodesArraysAsRepeatedKeys(t *testing.T) {
	// gh sends parameters as a query string when the method is GET (spec
	// §3.2 mirrors gh's flags); a typed number must arrive as its bare
	// literal, not as a quoted JSON string, and an array keeps its []
	// marker — verified against cli/cli's addQueryParam, see Query's doc
	// comment.
	var f Fields
	mustAdd(t, f.AddTyped("maxResults=50"))
	mustAdd(t, f.AddTyped("fields[]=summary"))
	mustAdd(t, f.AddTyped("fields[]=status"))
	mustAdd(t, f.AddRaw("jql=project = ABC"))
	q, err := f.Query()
	if err != nil {
		t.Fatal(err)
	}
	if got := q["maxResults"]; len(got) != 1 || got[0] != "50" {
		t.Fatalf("maxResults = %v, want [50]", got)
	}
	if got := strings.Join(q["fields[]"], ","); got != "summary,status" {
		t.Fatalf("fields[] = %v, want [summary status]: gh keeps the [] marker in the query string", q["fields[]"])
	}
	if _, unmarked := q["fields"]; unmarked {
		t.Fatalf("the array must not also appear without its marker: %v", q)
	}
	if got := q.Get("jql"); got != "project = ABC" {
		t.Fatalf("jql = %q", got)
	}
	var _ url.Values = q
}

func TestFieldQueryKeepsNestedObjectKeys(t *testing.T) {
	// A knowing divergence from gh, which drops the parent key here; see
	// Query's doc comment.
	var f Fields
	mustAdd(t, f.AddTyped("page[size]=25"))
	q, err := f.Query()
	if err != nil {
		t.Fatal(err)
	}
	if got := q.Get("page[size]"); got != "25" {
		t.Fatalf("page[size] = %q, want 25 (query = %v)", got, q)
	}
}

func TestFieldLenReportsEmptiness(t *testing.T) {
	var f Fields
	if f.Len() != 0 {
		t.Fatal("a fresh Fields must be empty")
	}
	mustAdd(t, f.AddTyped("a=1"))
	if f.Len() != 1 {
		t.Fatalf("Len = %d, want 1", f.Len())
	}
}

func mustAdd(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
