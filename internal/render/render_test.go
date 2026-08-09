package render

import (
	"bytes"
	"strings"
	"testing"
)

func TestJSONIsIndentedAtTTYCompactInPipe(t *testing.T) {
	v := map[string]any{"a": 1}

	var tty bytes.Buffer
	if err := JSON(&tty, v, Options{StdoutIsTTY: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tty.String(), "\n") {
		t.Fatal("expected indented JSON at a TTY")
	}

	var pipe bytes.Buffer
	if err := JSON(&pipe, v, Options{StdoutIsTTY: false}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(strings.TrimSpace(pipe.String()), "\n") != 0 {
		t.Fatal("expected compact JSON in a pipe")
	}
}
