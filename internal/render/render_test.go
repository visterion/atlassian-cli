package render

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestJSONIsIndentedAtTTYCompactInPipe pins the exact byte shape on both
// sides. A looser assertion (e.g. "contains a newline") passes even with
// the TTY/pipe branch deleted, because Fprintln always appends a trailing
// newline regardless of indentation — this test was caught doing exactly
// that in review round 1 and was verified to fail once the branch in JSON
// is replaced with a bare json.Marshal.
func TestJSONIsIndentedAtTTYCompactInPipe(t *testing.T) {
	v := map[string]any{"a": 1}

	var tty bytes.Buffer
	if err := JSON(&tty, v, Options{StdoutIsTTY: true}); err != nil {
		t.Fatal(err)
	}
	if got, want := tty.String(), "{\n  \"a\": 1\n}\n"; got != want {
		t.Fatalf("JSON at a TTY = %q, want %q", got, want)
	}

	var pipe bytes.Buffer
	if err := JSON(&pipe, v, Options{StdoutIsTTY: false}); err != nil {
		t.Fatal(err)
	}
	if got, want := pipe.String(), "{\"a\":1}\n"; got != want {
		t.Fatalf("JSON in a pipe = %q, want %q", got, want)
	}
}

func TestUseJSON(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		want bool
	}{
		{"tty, no flags", Options{StdoutIsTTY: true}, false},
		{"pipe, no flags", Options{StdoutIsTTY: false}, true},
		{"tty, --json", Options{StdoutIsTTY: true, JSON: true}, true},
		{"tty, --jq", Options{StdoutIsTTY: true, JQ: ".a"}, true},
		{"tty, --template", Options{StdoutIsTTY: true, Template: "{{.a}}"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.opts.UseJSON(); got != c.want {
				t.Fatalf("UseJSON() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestPagerEnabled(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		want bool
	}{
		{"tty, no flags", Options{StdoutIsTTY: true}, true},
		{"pipe, no flags", Options{StdoutIsTTY: false}, false},
		{"tty, --json", Options{StdoutIsTTY: true, JSON: true}, false},
		{"tty, --jq", Options{StdoutIsTTY: true, JQ: ".a"}, false},
		{"tty, --template", Options{StdoutIsTTY: true, Template: "{{.a}}"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.opts.PagerEnabled(); got != c.want {
				t.Fatalf("PagerEnabled() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestTable(t *testing.T) {
	var b bytes.Buffer
	err := Table(&b, []string{"NAME", "STATUS"}, [][]string{
		{"foo", "open"},
		{"a-longer-name", "closed"},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := "NAME           STATUS\n" +
		"foo            open\n" +
		"a-longer-name  closed\n"
	if got := b.String(); got != want {
		t.Fatalf("Table() =\n%q\nwant\n%q", got, want)
	}
}

// TestTableRuneWidth pins I-4: a multi-byte UTF-8 cell (byte length !=
// rune count) must not misalign the following column. "Müller" is 7 bytes
// but 6 runes; measuring width in bytes would leave one column too narrow
// and every column after it out of alignment.
func TestTableRuneWidth(t *testing.T) {
	var b bytes.Buffer
	err := Table(&b, []string{"NAME", "STATUS"}, [][]string{
		{"Müller", "open"},
		{"Ana", "closed"},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := "NAME    STATUS\n" +
		"Müller  open\n" +
		"Ana     closed\n"
	if got := b.String(); got != want {
		t.Fatalf("Table() with multi-byte cell =\n%q\nwant\n%q", got, want)
	}
}

func TestTableColorHeaderOnlyAtTTYWithoutNoColor(t *testing.T) {
	cases := []struct {
		name    string
		opts    Options
		colored bool
	}{
		{"tty, colour allowed", Options{StdoutIsTTY: true}, true},
		{"tty, NO_COLOR set", Options{StdoutIsTTY: true, NoColor: true}, false},
		{"pipe", Options{StdoutIsTTY: false}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := Table(&b, []string{"NAME"}, [][]string{{"foo"}}, c.opts); err != nil {
				t.Fatal(err)
			}
			hasEscape := strings.Contains(b.String(), "\x1b[1m")
			if hasEscape != c.colored {
				t.Fatalf("header colour = %v, want %v (output: %q)", hasEscape, c.colored, b.String())
			}
		})
	}
}

func TestWarnWritesToStderr(t *testing.T) {
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	Warn("something went %s", "wrong")
	w.Close()
	os.Stderr = orig

	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out), "something went wrong\n"; got != want {
		t.Fatalf("Warn output = %q, want %q", got, want)
	}
}

// TestPagerDiscardsExitStatus feeds a pager command that exits non-zero
// (`sh -c "cat; exit 7"`) and confirms the returned wait function neither
// panics nor otherwise surfaces that status — the pager's exit code must
// never reach atl's own exit code (spec §3.3).
func TestPagerDiscardsExitStatus(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh available")
	}
	var out bytes.Buffer
	pipe, wait := Pager(&out, "cat >&2; exit 7")
	io.WriteString(pipe, "piped through the pager\n")
	pipe.Close()
	wait() // must not panic and has nothing to return

	// The pager wrote to its own Stderr, not out; out only receives what
	// the pager itself writes to its stdout (which "cat >&2" deliberately
	// avoids), so this just confirms Pager did not block forever and
	// wait() returned.
}

// TestPagerForwardsOutput confirms bytes written to the pipe actually
// reach the underlying writer through the spawned pager process.
func TestPagerForwardsOutput(t *testing.T) {
	if _, err := exec.LookPath("cat"); err != nil {
		t.Skip("no cat available")
	}
	var out bytes.Buffer
	pipe, wait := Pager(&out, "cat")
	io.WriteString(pipe, "hello from the pager\n")
	pipe.Close()
	wait()

	if got, want := out.String(), "hello from the pager\n"; got != want {
		t.Fatalf("Pager output = %q, want %q", got, want)
	}
}

func TestNoColorEnabled(t *testing.T) {
	orig, wasSet := os.LookupEnv("NO_COLOR")
	defer func() {
		if wasSet {
			os.Setenv("NO_COLOR", orig)
		} else {
			os.Unsetenv("NO_COLOR")
		}
	}()

	os.Unsetenv("NO_COLOR")
	if noColorEnabled() {
		t.Fatal("noColorEnabled() = true with NO_COLOR unset")
	}
	os.Setenv("NO_COLOR", "1")
	if !noColorEnabled() {
		t.Fatal("noColorEnabled() = false with NO_COLOR set")
	}
}

// TestDetectOptionsStdoutNotATerminal confirms DetectOptions actually
// calls through to term.IsTerminal on the streams it is given, rather than
// e.g. always returning true: a regular file is never a terminal, so
// StdoutIsTTY/StderrIsTTY must come back false for one.
func TestDetectOptionsStdoutNotATerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "not-a-tty")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	opts := DetectOptions(f, f, false, "", "")
	if opts.StdoutIsTTY {
		t.Fatal("StdoutIsTTY = true for a regular file")
	}
	if opts.StderrIsTTY {
		t.Fatal("StderrIsTTY = true for a regular file")
	}
}

// TestDetectOptionsNilFile confirms DetectOptions treats a nil *os.File —
// what AsFile returns for a writer that was never a real file, e.g. a
// bytes.Buffer substituted for cobra's output in a test — as "not a
// terminal" rather than panicking on a nil Fd() dereference (review round
// 2, cheap fold-in).
func TestDetectOptionsNilFile(t *testing.T) {
	opts := DetectOptions(nil, nil, false, "", "")
	if opts.StdoutIsTTY {
		t.Fatal("StdoutIsTTY = true for a nil file")
	}
	if opts.StderrIsTTY {
		t.Fatal("StderrIsTTY = true for a nil file")
	}
}

// TestAsFile confirms AsFile recognises a real *os.File and rejects
// anything else, without panicking.
func TestAsFile(t *testing.T) {
	if got := AsFile(os.Stdout); got != os.Stdout {
		t.Fatalf("AsFile(os.Stdout) = %v, want os.Stdout", got)
	}
	var buf bytes.Buffer
	if got := AsFile(&buf); got != nil {
		t.Fatalf("AsFile(non-file writer) = %v, want nil", got)
	}
}

// TestPagerChildDoesNotInheritSecrets is final review M-1. The pager runs
// through `sh -c`, so $PAGER is whatever the environment or a shell profile
// says -- and it was inheriting atl's own environment untouched, ATL_TOKEN
// and ATL_STORE_PASSPHRASE included. credential_exec has stripped them
// since Task 11; this path had not.
func TestPagerChildDoesNotInheritSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the pager is invoked through sh")
	}
	t.Setenv("ATL_TOKEN", "pager-would-see-this-token")
	t.Setenv("ATL_STORE_PASSPHRASE", "pager-would-see-this-passphrase")
	t.Setenv("ATL_CONTEXT", "acme")

	dump := filepath.Join(t.TempDir(), "env.txt")
	w, wait := Pager(io.Discard, "env > "+dump)
	if _, err := io.WriteString(w, "output\n"); err != nil {
		t.Fatal(err)
	}
	wait()

	raw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatalf("the pager did not run: %v", err)
	}
	for _, secret := range []string{"pager-would-see-this-token", "pager-would-see-this-passphrase"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the pager inherited %q", secret)
		}
	}
	// The control: the child still gets a usable environment, so this is a
	// filter and not an empty env.
	if !strings.Contains(string(raw), "ATL_CONTEXT=acme") {
		t.Errorf("the pager lost non-secret variables too:\n%s", raw)
	}
}
