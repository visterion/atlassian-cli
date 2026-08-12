// Package render implements the output contract from spec §3.3: format
// keys on stdout's TTY-ness, decoration (colour, the pager, progress) keys
// on stderr's. A script piping stdout still sees warnings on stderr as
// long as stderr itself is a terminal — that is the case the whole package
// exists to get right.
package render

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/visterion/atlassian-cli/internal/secretenv"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Options carries the presentation decisions a command needs to render its
// result. StdoutIsTTY and StderrIsTTY are queried independently because
// format and decoration key on different streams (spec §3.3): a command
// piped into another program (stdout is not a TTY) still shows warnings on
// stderr when a human is watching it (stderr is a TTY).
type Options struct {
	// JSON forces JSON output even when stdout is a TTY (the --json flag).
	JSON bool
	// JQ is a jq expression applied to the JSON representation before it is
	// written out (the --jq flag).
	JQ string
	// Template is a go-template expression applied instead of JQ (the
	// --template flag). Only one of JQ/Template is expected to be set;
	// callers are responsible for enforcing that.
	Template string

	StdoutIsTTY bool
	StderrIsTTY bool

	// NoColor disables ANSI colour in table output, honouring NO_COLOR
	// (https://no-color.org) regardless of TTY-ness.
	NoColor bool
}

// DetectOptions builds Options from the real streams a command runs
// against: stdout's and stderr's TTY-ness are queried independently via
// term.IsTerminal (spec §3.3), and NoColor honours NO_COLOR
// (https://no-color.org) regardless of TTY-ness. json, jq and tmpl carry
// straight through from the parsed --json/--jq/--template flags. Either
// file may be nil (see AsFile), in which case that stream is treated as
// not a terminal — the correct answer for a writer that was never a
// terminal to begin with, e.g. a bytes.Buffer a test substituted for
// cobra's output.
func DetectOptions(stdout, stderr *os.File, json bool, jq, tmpl string) Options {
	return Options{
		JSON:        json,
		JQ:          jq,
		Template:    tmpl,
		StdoutIsTTY: isTerminalFile(stdout),
		StderrIsTTY: isTerminalFile(stderr),
		NoColor:     noColorEnabled(),
	}
}

// isTerminalFile reports whether f is a terminal, treating a nil f (see
// AsFile) as "not a terminal" rather than dereferencing it.
func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// AsFile returns w as an *os.File when it is one, or nil otherwise. It is
// the bridge between a cobra command's OutOrStdout()/ErrOrStderr() —
// which is normally os.Stdout/os.Stderr, but may be any io.Writer a
// caller substituted, e.g. in a test — and DetectOptions, which needs a
// real file descriptor to query TTY-ness. A command must detect TTY-ness
// from the stream it is actually about to write to, not from the process's
// real os.Stdout/os.Stderr by name: those can differ whenever cobra's
// output has been redirected, and detecting from the wrong stream would
// key the output contract off a stream nothing is reading (review round
// 2, cheap fold-in).
func AsFile(w io.Writer) *os.File {
	if f, ok := w.(*os.File); ok {
		return f
	}
	return nil
}

// noColorEnabled reports whether the NO_COLOR convention
// (https://no-color.org) is active. Split out from DetectOptions so it can
// be exercised without a real terminal.
func noColorEnabled() bool {
	return os.Getenv("NO_COLOR") != ""
}

// UseJSON reports whether v should be rendered as JSON rather than as a
// table: either the caller forced it (--json, --jq, --template) or stdout
// is not a terminal (spec §3.3).
func (o Options) UseJSON() bool {
	return o.JSON || o.JQ != "" || o.Template != "" || !o.StdoutIsTTY
}

// PagerEnabled reports whether output should be routed through a pager.
// The pager never changes the process exit code (spec §3.3) and is
// disabled outright when stdout is not a TTY or when JSON/JQ/Template was
// requested — piping through `less` would corrupt machine-readable output
// and there is no terminal to page on in the first place.
func (o Options) PagerEnabled() bool {
	if !o.StdoutIsTTY {
		return false
	}
	if o.JSON || o.JQ != "" || o.Template != "" {
		return false
	}
	return true
}

// JSON writes v to w as JSON: indented when stdout is a TTY (so a human
// reading it directly can parse it visually), compact when stdout is a
// pipe (so downstream tools get one value per call without extra
// whitespace to strip). Indentation keys on opts.StdoutIsTTY, not on
// whether w happens to be os.Stdout, so callers can render into a buffer
// (e.g. before piping through --jq) and still get the TTY-appropriate
// shape.
func JSON(w io.Writer, v any, opts Options) error {
	var b []byte
	var err error
	if opts.StdoutIsTTY {
		b, err = json.MarshalIndent(v, "", "  ")
	} else {
		b, err = json.Marshal(v)
	}
	if err != nil {
		return fmt.Errorf("rendering JSON: %w", err)
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

// Table writes headers and rows as a simple padded table. It is used only
// by the convenience commands (spec §3.1); atl api always emits JSON
// because its response shapes have no fixed column schema (spec §3.3).
// Column widths are measured in runes, not bytes: a Jira summary or
// display name containing umlauts or other multi-byte UTF-8 text must not
// misalign every column after it.
func Table(w io.Writer, headers []string, rows [][]string, opts Options) error {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) {
				if n := utf8.RuneCountInString(cell); n > widths[i] {
					widths[i] = n
				}
			}
		}
	}

	var b strings.Builder
	writeRow := func(cells []string, bold bool) {
		for i, cell := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			display := cell
			if bold {
				display = colorize(cell, opts)
			}
			b.WriteString(display)
			if i < len(widths)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell)))
			}
		}
		b.WriteString("\n")
	}
	writeRow(headers, true)
	for _, row := range rows {
		writeRow(row, false)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// colorize bolds s for the table header row, but only when colour is
// actually usable: stdout is a terminal (decoration follows stdout's
// TTY-ness alongside format, spec §3.3 — a piped table is JSON anyway, but
// this guard also protects a caller rendering into a buffer) and NO_COLOR
// has not been set.
func colorize(s string, opts Options) string {
	if !opts.StdoutIsTTY || opts.NoColor {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

// Warn writes a warning or diagnostic line to stderr. It always writes to
// stderr, regardless of any Options — warnings must never end up on
// stdout, which is the one output path a script may be parsing (spec
// §3.3).
func Warn(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

// Pager runs cmdline (typically from $PAGER, falling back to "less") and
// returns a WriteCloser that feeds it. The pager's own exit status is
// never surfaced: atl's exit code always reflects the command that
// produced the output, never the pager that happened to display it (spec
// §3.3). If the pager cannot be started, out is returned unchanged so
// output still reaches the terminal.
func Pager(out io.Writer, cmdline string) (io.WriteCloser, func()) {
	if cmdline == "" {
		cmdline = os.Getenv("PAGER")
	}
	if cmdline == "" {
		cmdline = "less"
	}

	// cmdline is $PAGER (or --template's ilk) or the "less" default, run
	// through a shell exactly the way git/gh/less-invoking tools do so a
	// user's "less -R" or "col -x | less" pager setting works unmodified.
	// It is never network- or response-body-derived: the only inputs are
	// this process's own environment and a hardcoded fallback.
	cmd := exec.Command("sh", "-c", cmdline) // #nosec G204 G702 -- $PAGER/"less", run like git/gh's own pager invocation; not attacker-influenced input
	// The pager inherits a *sanitized* environment, exactly like a
	// credential_exec command does (final review M-1). It is a child
	// process started through a shell, and $PAGER comes from the
	// environment or a shell profile: whoever can set it could otherwise
	// read ATL_TOKEN and ATL_STORE_PASSPHRASE straight out of the
	// inherited environment, which spec §4.7 names as its own threat class.
	cmd.Env = secretenv.Sanitized()
	cmd.Stdout = out
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return nopWriteCloser{out}, func() {}
	}
	if err := cmd.Start(); err != nil {
		return nopWriteCloser{out}, func() {}
	}

	wait := func() {
		// Closing our end of the pipe signals EOF to the pager so it can
		// finish and exit; a Close error here has no recovery action -- the
		// pipe is being torn down either way, and cmd.Wait() below is what
		// actually reaps the child.
		pipe.Close() // #nosec G104 -- shutdown-path pipe close, nothing to recover into
		// Discarded deliberately: the pager's exit status must never leak
		// into atl's own exit code (spec §3.3).
		_ = cmd.Wait()
	}
	return pipe, wait
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }
