package api

import (
	"strings"
	"testing"
)

func TestSelectAdapterPrecedence(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		// Offset before cursor: PageBeanProject carries isLast AND values, so a
		// naive cursor check would look for a nonexistent "issues" field.
		{"PageBeanProject", `{"startAt":0,"maxResults":50,"total":100,"isLast":false,"nextPage":"x","values":[]}`, "jira-offset"},
		{"PageOfComments", `{"startAt":0,"maxResults":50,"total":250,"comments":[]}`, "jira-offset"},
		{"SearchAndReconcile", `{"issues":[],"nextPageToken":"t","isLast":false}`, "jira-cursor"},
		{"ConfluenceV2", `{"results":[],"_links":{"next":"/wiki/api/v2/pages?cursor=x"}}`, "confluence"},
		{"Bitbucket", `{"values":[],"page":1,"pagelen":10,"size":4}`, "bitbucket"},
		{"BareArray", `[{"accountId":"a"}]`, "jira-bare-array"},
	}
	for _, c := range cases {
		a, err := SelectAdapter([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if a.Name() != c.want {
			t.Errorf("%s: adapter = %q, want %q", c.name, a.Name(), c.want)
		}
	}
}

// TestSelectAdapterDetectsOnEnvelopeNotCursor is the isolation test for the
// single most consequential rule in §5: detection keys on the page
// envelope, never on the presence of a cursor. Every fixture here is a
// last-or-only page — no next, no nextPageToken, no Link header, no
// _links.next — which is what a single-page or empty result looks like on
// the wire (live-verified for Bitbucket in §5). An implementation that
// detected on the cursor field would report "unknown format" for all of
// them.
func TestSelectAdapterDetectsOnEnvelopeNotCursor(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"BitbucketSinglePage", `{"values":[{"a":1}],"page":1,"pagelen":100,"size":4}`, "bitbucket"},
		{"BitbucketEmpty", `{"values":[],"page":1,"pagelen":100,"size":0}`, "bitbucket"},
		{"ConfluenceNoLinks", `{"results":[{"id":"1"}],"_links":{"base":"https://x"}}`, "confluence"},
		{"ConfluenceEmpty", `{"results":[]}`, "confluence"},
		{"JiraCursorIsLastOnly", `{"issues":[{"id":"1"}],"isLast":true}`, "jira-cursor"},
		{"JiraOffsetNoNextPage", `{"startAt":0,"maxResults":50,"total":3,"values":[{"id":"1"}]}`, "jira-offset"},
	}
	for _, c := range cases {
		a, err := SelectAdapter([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: a page without any cursor must still be recognised: %v", c.name, err)
		}
		if a.Name() != c.want {
			t.Errorf("%s: adapter = %q, want %q", c.name, a.Name(), c.want)
		}
	}
}

// TestSelectAdapterOffsetRuleIsCheckedBeforeCursorRule isolates the
// ordering half of §5's precedence rule. TestSelectAdapterPrecedence cannot
// do it: its PageBeanProject fixture has no `issues` field, so the cursor
// rule rejects it regardless of the order the rules are evaluated in, and
// swapping the two adapters leaves that test green (verified by mutation).
// This envelope satisfies *both* rules, so only the order decides.
func TestSelectAdapterOffsetRuleIsCheckedBeforeCursorRule(t *testing.T) {
	body := `{"startAt":0,"maxResults":50,"total":100,"isLast":false,"nextPageToken":"t","issues":[{"n":1}]}`
	a, err := SelectAdapter([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if a.Name() != "jira-offset" {
		t.Fatalf("adapter = %q, want jira-offset: the offset rule is checked first (spec §5)", a.Name())
	}
}

// TestSelectAdapterCursorRuleRequiresIssues isolates the other half of the
// same precedence rule — the cursor rule's additional `issues` requirement,
// which the ordering alone also covers, so neither is observable through
// the other's fixture. Here the cursor rule would swallow a Confluence page
// (checked after it) if isLast alone were enough.
func TestSelectAdapterCursorRuleRequiresIssues(t *testing.T) {
	body := `{"results":[{"n":1}],"isLast":true}`
	a, err := SelectAdapter([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if a.Name() != "confluence" {
		t.Fatalf("adapter = %q, want confluence: the cursor rule needs an issues field (spec §5)", a.Name())
	}
}

func TestSelectAdapterUnknownEnvelopeFails(t *testing.T) {
	if _, err := SelectAdapter([]byte(`{"foo":"bar"}`)); err == nil {
		t.Fatal("an envelope with no item field must fail loudly on page 1, not truncate silently")
	}
}

func TestSelectAdapterInvalidJSONFails(t *testing.T) {
	if _, err := SelectAdapter([]byte(`not json`)); err == nil {
		t.Fatal("an unparseable body must fail, not be treated as an unknown shape")
	}
}

func TestOffsetItemFieldTieBreak(t *testing.T) {
	// Two array fields: the preference list decides. None of these may error.
	cases := []struct{ body, wantFirst string }{
		{`{"startAt":0,"maxResults":2,"total":4,"isLast":false,"statuses":[{"a":1}],"values":[{"b":1},{"b":2}]}`, `{"b":1}`},
		{`{"startAt":0,"maxResults":2,"total":4,"createMetaIssueType":[{"x":1}],"issueTypes":[{"y":1},{"y":2}]}`, `{"y":1}`},
		{`{"startAt":0,"maxResults":2,"total":4,"fields":[{"x":1}],"results":[{"z":1},{"z":2}]}`, `{"z":1}`},
	}
	for _, c := range cases {
		a, err := SelectAdapter([]byte(c.body))
		if err != nil {
			t.Fatalf("tie-break must not error: %v", err)
		}
		items, err := a.Items([]byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		if len(items) == 0 || string(items[0]) != c.wantFirst {
			t.Errorf("items[0] = %s, want %s", items[0], c.wantFirst)
		}
	}
}

// TestOffsetItemFieldDiscovered covers stage 2: exactly one array field
// wins, whatever it is called. The names are the ones the swagger documents
// (§2.3), but the rule must not be an enumeration of them — "kittens" is in
// the table precisely because no list contains it.
func TestOffsetItemFieldDiscovered(t *testing.T) {
	cases := []struct{ field, body string }{
		{"values", `{"startAt":0,"maxResults":2,"total":4,"values":[{"n":1}]}`},
		{"comments", `{"startAt":0,"maxResults":2,"total":4,"comments":[{"n":1}]}`},
		{"worklogs", `{"startAt":0,"maxResults":2,"total":4,"worklogs":[{"n":1}]}`},
		{"histories", `{"startAt":0,"maxResults":2,"total":4,"histories":[{"n":1}]}`},
		{"dashboards", `{"startAt":0,"maxResults":2,"total":4,"dashboards":[{"n":1}]}`},
		{"kittens", `{"startAt":0,"maxResults":2,"total":4,"kittens":[{"n":1}]}`},
	}
	for _, c := range cases {
		a, err := SelectAdapter([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.field, err)
		}
		items, err := a.Items([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.field, err)
		}
		if len(items) != 1 || string(items[0]) != `{"n":1}` {
			t.Errorf("%s: items = %v", c.field, items)
		}
	}
}

func TestOffsetNoArrayFieldFails(t *testing.T) {
	// ExpandPrioritySchemePage carries startAt/maxResults/total and no array.
	if _, err := SelectAdapter([]byte(`{"startAt":0,"maxResults":50,"total":0}`)); err == nil {
		t.Fatal("no candidate array field must be exit 1, not an empty harvest")
	}
}

func TestOffsetTwoUnknownArrayFieldsFailsNamingCandidates(t *testing.T) {
	_, err := SelectAdapter([]byte(`{"startAt":0,"maxResults":2,"total":4,"kittens":[{"a":1}],"puppies":[{"b":1}]}`))
	if err == nil {
		t.Fatal("two candidates with no preference-list hit must fail, not be guessed")
	}
	for _, want := range []string{"kittens", "puppies", "--jq"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// TestOffsetMetaFieldsAreNotItemCandidates keeps the exclusion list honest:
// this envelope has exactly one non-meta array field, so if any of the meta
// names counted as a candidate the tie-break would fire (or fail) instead
// of stage 2 winning outright.
func TestOffsetMetaFieldsAreNotItemCandidates(t *testing.T) {
	body := `{"startAt":0,"maxResults":2,"total":4,"self":["a"],"nextPage":["b"],"prev":["c"],"next":["d"],"kittens":[{"n":1}]}`
	a, err := SelectAdapter([]byte(body))
	if err != nil {
		t.Fatalf("meta fields must be excluded from the candidate set: %v", err)
	}
	items, err := a.Items([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || string(items[0]) != `{"n":1}` {
		t.Errorf("items = %v", items)
	}
}

// TestItemsMissingFieldIsAnError covers §5's "the item field is part of the
// adapter, not guessed: a missing expected field is an error, not an empty
// harvest" — for a later page that suddenly lost the field the adapter was
// selected on.
func TestItemsMissingFieldIsAnError(t *testing.T) {
	a, err := SelectAdapter([]byte(`{"issues":[],"nextPageToken":"t"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Items([]byte(`{"nextPageToken":"t"}`)); err == nil {
		t.Fatal("a page missing the adapter's item field must be an error, not an empty harvest")
	}
}
