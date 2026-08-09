package cli_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/rogpeppe/go-internal/testscript"
	"github.com/ufelmann/atlassian-cli/internal/cli"
)

// TestMain registers "atl" as an in-process command for the testscript
// engine: `exec atl ...` in a .txtar script re-execs this test binary,
// which then runs cli.Main instead of the normal test harness. cli.Main is
// the exact function cmd/atl/main.go calls (see internal/cli/main.go) —
// the harness exercises the real entry point, not a parallel
// reimplementation of it (fixed in review round 1, C-2).
func TestMain(m *testing.M) {
	os.Exit(testscript.RunMain(m, map[string]func() int{
		"atl": cli.Main,
	}))
}

func TestScripts(t *testing.T) {
	testscript.Run(t, testscript.Params{
		Dir:  "testdata/script",
		Cmds: scriptCmds,
	})
}

// scriptCmds are custom testscript commands beyond the built-in set,
// needed for assertions the built-ins can't make on their own.
var scriptCmds = map[string]func(ts *testscript.TestScript, neg bool, args []string){
	// status runs a command exactly like exec, but instead of failing the
	// test on a non-zero exit, writes the command's exact integer exit
	// code to outfile. The built-in "! exec cmd" only asserts "non-zero",
	// which a regression turning a usage error into exit 2 (the failure
	// spec §3.4 warns about) would still satisfy (review round 1, I-1).
	"status": cmdStatus,

	// blockandsignal starts a real "atl" subprocess running the hidden
	// __block-until-canceled command, sends it a real SIGINT after it has
	// had time to install its signal handler, waits for it to exit, and
	// writes the resulting exit code and captured stderr to files. This
	// exercises cli.Execute's actual signal-to-exit-code plumbing
	// end-to-end (spec §3.4) — not just mapError in isolation — proving
	// review round 1's C-3 fix (a first SIGINT must produce exit 2, not
	// hang forever).
	"blockandsignal": cmdBlockAndSignal,
}

func cmdStatus(ts *testscript.TestScript, neg bool, args []string) {
	if neg {
		ts.Fatalf("unsupported: ! status")
	}
	if len(args) < 2 {
		ts.Fatalf("usage: status outfile cmd [args...]")
	}
	outFile, cmdArgs := args[0], args[1:]

	err := ts.Exec(cmdArgs[0], cmdArgs[1:]...)
	code := exitCodeOf(ts, err)
	ts.Check(os.WriteFile(ts.MkAbs(outFile), []byte(strconv.Itoa(code)+"\n"), 0o644))
}

func cmdBlockAndSignal(ts *testscript.TestScript, neg bool, args []string) {
	if neg {
		ts.Fatalf("unsupported: ! blockandsignal")
	}
	if len(args) != 2 {
		ts.Fatalf("usage: blockandsignal exitcode-file stderr-file")
	}
	exitFile, stderrFile := args[0], args[1]

	// PATH already has the copy of this test binary registered as "atl"
	// (testscript.Main sets that up process-wide before m.Run), so a
	// plain LookPath finds it without reimplementing that resolution.
	path, err := exec.LookPath("atl")
	ts.Check(err)

	cmd := exec.Command(path, "__block-until-canceled")
	cmd.Env = append(os.Environ(), "ATL_TEST_HOOKS=1")
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	ts.Check(cmd.Start())

	// Give the child a moment to install its signal handler and reach the
	// blocking RunE before delivering the interrupt. cli.Execute installs
	// signal.NotifyContext before cobra dispatches to any command, so
	// this margin is generous, not a tight race.
	time.Sleep(200 * time.Millisecond)
	ts.Check(cmd.Process.Signal(os.Interrupt))

	waitErr := cmd.Wait()
	code := exitCodeOf(ts, waitErr)
	ts.Check(os.WriteFile(ts.MkAbs(exitFile), []byte(strconv.Itoa(code)+"\n"), 0o644))
	ts.Check(os.WriteFile(ts.MkAbs(stderrFile), stderrBuf.Bytes(), 0o644))
}

// exitCodeOf extracts the numeric process exit code from err, which is
// either nil (exit 0) or an *exec.ExitError (any other exit code). Any
// other error (the command could not even be started) is a harness
// failure, not a code to record.
func exitCodeOf(ts *testscript.TestScript, err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	ts.Fatalf("running command: %v", err)
	return -1
}
