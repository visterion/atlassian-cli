package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"golang.org/x/term"
)

// isTerminal reports whether w (or r) is a terminal. Split out so the
// prompt helpers below can be reasoned about without a pty in every test.
func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// promptFor asks a question on stderr and reads one line from stdin.
//
// The prompt goes to stderr, not stdout: a command whose stdout a script is
// parsing must not have a question mixed into it (spec §3.3). An empty
// answer is returned as an empty string; callers decide whether that is
// allowed.
//
// With no terminal there is nobody to answer, so the caller is told which
// flag to pass instead of the process blocking forever on a closed stdin.
func promptFor(cmd *cobra.Command, label string) (string, error) {
	if !stdinIsTerminal() {
		return "", exitcode.NewError(fmt.Errorf("no terminal to prompt on (%q): pass the value as a flag", strings.TrimSpace(label)))
	}
	fmt.Fprint(cmd.ErrOrStderr(), label)
	reader := bufio.NewReader(cmd.InOrStdin())
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		// EOF with nothing typed is the user closing the prompt, which is
		// a cancellation (exit 2), not a failure (spec §3.4).
		return "", exitcode.NewCancel(fmt.Errorf("no answer to %q", strings.TrimSpace(label)))
	}
	return strings.TrimSpace(line), nil
}

// readSecret asks for a value without echoing it. It reads from the real
// terminal file descriptor, which is the only way to turn echo off, and is
// therefore only reached once stdinIsTerminal has said there is one.
//
// what and destination are separate parameters rather than one ready-made
// label so that no caller can prompt for a secret without saying where it
// goes (final review, closing round). The old signature took the whole
// label, and both callers passed a bare "API token: " / "OAuth client
// secret: " — so `atl login --renew` on a context whose `site` had been
// rewritten by hand read a freshly typed token and only afterwards printed
// which host it had gone to. Making the destination a parameter turns
// "every secret prompt names its destination" into something the compiler
// enforces instead of something a sweep has to keep rediscovering.
func readSecret(cmd *cobra.Command, what, destination string) (string, error) {
	label := fmt.Sprintf("%s for %s: ", what, destination)
	fmt.Fprint(cmd.ErrOrStderr(), label)
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(cmd.ErrOrStderr())
	if err != nil {
		return "", exitcode.NewError(fmt.Errorf("reading %q: %w", strings.TrimSpace(label), err))
	}
	return strings.TrimSpace(string(raw)), nil
}
