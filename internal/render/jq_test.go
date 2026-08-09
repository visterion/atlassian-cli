package render

import "testing"

func TestApplyJQ(t *testing.T) {
	out, err := ApplyJQ([]byte(`[{"key":"A"},{"key":"B"}]`), ".[].key")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "\"A\"\n\"B\"\n" {
		t.Fatalf("ApplyJQ = %q", out)
	}
}

func TestApplyJQInvalidExpression(t *testing.T) {
	if _, err := ApplyJQ([]byte(`{}`), ".[["); err == nil {
		t.Fatal("a broken jq expression must be a clear error")
	}
}
