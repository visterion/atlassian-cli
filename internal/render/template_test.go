package render

import (
	"strings"
	"testing"
)

func TestApplyTemplateRangesOverAnArray(t *testing.T) {
	out, err := ApplyTemplate([]byte(`[{"key":"A"},{"key":"B"}]`), `{{range .}}{{.key}} {{end}}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "A B" {
		t.Fatalf("out = %q", out)
	}
}

func TestApplyTemplateKeepsNumberLiterals(t *testing.T) {
	// UseNumber, not float64: an issue id of 20 digits must not come out as
	// 1.2345678901234568e+19.
	out, err := ApplyTemplate([]byte(`{"id":12345678901234567890}`), `{{.id}}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "12345678901234567890" {
		t.Fatalf("out = %q", out)
	}
}

func TestApplyTemplateJSONHelper(t *testing.T) {
	out, err := ApplyTemplate([]byte(`{"fields":{"a":1}}`), `{{json .fields}}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != `{"a":1}` {
		t.Fatalf("out = %q", out)
	}
}

func TestApplyTemplateInvalidExpressionIsAnErrorNotAPanic(t *testing.T) {
	if _, err := ApplyTemplate([]byte(`{}`), `{{range}}`); err == nil {
		t.Fatal("a broken template must be an error")
	}
	if _, err := ApplyTemplate([]byte(`not json`), `{{.}}`); err == nil {
		t.Fatal("an unparseable input must be an error")
	}
}
