package cli_test

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/rogpeppe/go-internal/testscript"
	"github.com/visterion/atlassian-cli/internal/cli"
	"github.com/visterion/atlassian-cli/internal/config/configtest"
)

// TestMain registers "atl" as an in-process command for the testscript
// engine: `exec atl ...` in a .txtar script re-execs this test binary,
// which then runs cli.Main instead of the normal test harness. cli.Main is
// the exact function cmd/atl/main.go calls (see internal/cli/main.go) —
// the harness exercises the real entry point, not a parallel
// reimplementation of it (fixed in review round 1, C-2).
func TestMain(m *testing.M) {
	testscript.Main(m, map[string]func(){
		"atl": func() { os.Exit(cli.Main()) },
	})
}

func TestScripts(t *testing.T) {
	testscript.Run(t, testscript.Params{
		Dir:   "testdata/script",
		Cmds:  scriptCmds,
		Setup: redirectConfigHome,
	})
}

// redirectConfigHome points os.UserConfigDir, for every `atl` the scripts
// run, at a directory inside the script's own $WORK, and exports
// $CONFIGDIR as the directory config.yml lives in there.
//
// It is Setup rather than two `env` lines per script because the two lines
// were wrong. Every script set XDG_CONFIG_HOME and APPDATA and then wrote
// to $WORK/config/atl, which is right on Linux and Windows and misses
// macOS entirely: os.UserConfigDir reads neither variable there, it reads
// $HOME. On the first macos-latest CI run four of these scripts failed —
// three of them with "creating lock directory /no-home/Library/Application
// Support/atl: mkdir /no-home: read-only file system", i.e. against
// testscript's deliberately unwritable default $HOME, and config.txtar by
// silently loading an empty config instead of the one it had just copied
// in. The scripts were wrong, not atl.
//
// $CONFIGDIR spares the scripts from knowing which of the three layouts
// they are on. Note it contains a space on macOS ("Application Support");
// testscript expands variables after splitting arguments and does not
// resplit the result, so `cp config.yml $CONFIGDIR/config.yml` stays one
// argument.
func redirectConfigHome(e *testscript.Env) error {
	base := filepath.Join(e.WorkDir, "config")
	for k, v := range configtest.Env(base) {
		e.Setenv(k, v)
	}
	e.Setenv("CONFIGDIR", configtest.Dir(base))
	return nil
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

	// blockandsignal starts a real "atl" subprocess running the named
	// hidden hook command (see internal/cli/testhooks.go), waits for its
	// readiness marker on stderr, sends it numSignals real SIGINTs, waits
	// for it to exit, and writes the resulting exit code and captured
	// stderr to files. This exercises cli.Execute's actual
	// signal-to-exit-code plumbing end-to-end (spec §3.4) — not just
	// mapError in isolation — for both the first-signal path
	// (__block-until-canceled, review round 1's C-3) and the
	// second-signal escalation path (__ignore-cancel, review round 2's
	// N-1, which had no covering test before this).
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
	if len(args) != 4 {
		ts.Fatalf("usage: blockandsignal hook-command num-signals exitcode-file stderr-file")
	}
	hookCmd, numSignalsStr, exitFile, stderrFile := args[0], args[1], args[2], args[3]
	numSignals, err := strconv.Atoi(numSignalsStr)
	if err != nil || numSignals < 1 {
		ts.Fatalf("blockandsignal: invalid num-signals %q", numSignalsStr)
	}

	// PATH already has the copy of this test binary registered as "atl"
	// (testscript.Main sets that up process-wide before m.Run), so a
	// plain LookPath finds it without reimplementing that resolution.
	path, lookErr := exec.LookPath("atl")
	ts.Check(lookErr)

	cmd := exec.Command(path, hookCmd)
	cmd.Env = append(os.Environ(), "ATL_TEST_HOOKS=1")

	stderrPipe, pipeErr := cmd.StderrPipe()
	ts.Check(pipeErr)

	var (
		stderrBuf bytes.Buffer
		ready     = make(chan struct{})
		readyOnce sync.Once
		readDone  = make(chan struct{})
	)
	go func() {
		// exec.Cmd.Wait's own docs: "it is incorrect to call Wait before
		// all reads from the pipe have completed" — Wait closes the pipe
		// once the process exits, and a concurrent, un-synchronized
		// Scan()/Wait() pair races that close against the still-in-flight
		// read, which can truncate the last line(s) written right before
		// exit (observed here: the "atl: context canceled" line went
		// missing under load with the original unsynchronized version of
		// this helper). readDone closes only once Scan() has hit EOF, and
		// cmd.Wait() below is not called until then.
		defer close(readDone)
		scanner := bufio.NewScanner(stderrPipe)
		for scanner.Scan() {
			line := scanner.Text()
			stderrBuf.WriteString(line)
			stderrBuf.WriteByte('\n')
			if line == "ready" {
				readyOnce.Do(func() { close(ready) })
			}
		}
	}()

	ts.Check(cmd.Start())
	// Guards every path below, including the ts.Fatalf timeout paths a few
	// lines down: without this, a genuine regression that leaves the hook
	// process unkillable (exactly the failure mode this whole harness
	// exists to catch) orphans it instead of failing cleanly — the
	// reviewer hit this by hand (kill -9) during the N-1 mutation run, and
	// on CI it would be a leaked process per failing run (review round 3,
	// N-4). Killing an already-exited process is a harmless no-op error,
	// discarded here on purpose.
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	// Wait for the hook's readiness marker instead of a fixed sleep
	// (review round 2, N-3): under a loaded or parallel run, a fixed
	// sleep can fire before the child has installed its signal channel,
	// in which case the signal hits Go's default disposition and the
	// exit code is wrong for reasons unrelated to what this test checks.
	// Also race the marker against readDone (review round 3 fold-in): a
	// child that dies before ever printing "ready" would otherwise burn
	// the full 10s timeout before failing.
	select {
	case <-ready:
	case <-readDone:
		ts.Fatalf("blockandsignal: %s exited before printing its readiness marker", hookCmd)
	case <-time.After(10 * time.Second):
		ts.Fatalf("blockandsignal: %s never printed its readiness marker", hookCmd)
	}

	for i := 0; i < numSignals; i++ {
		ts.Check(cmd.Process.Signal(os.Interrupt))
		if i < numSignals-1 {
			// A short gap between successive signals: POSIX standard
			// signals are not queued, only pending, so two SIGINTs sent
			// back-to-back with no gap risk being coalesced into one
			// delivery. This margin is far larger than the time Execute's
			// signal-handling goroutine needs to have already processed
			// the first one.
			time.Sleep(50 * time.Millisecond)
		}
	}

	// The reader goroutine reaches EOF (readDone closes) once the child
	// closes its end of the stderr pipe, which happens at process exit —
	// only then is it safe to call Wait (see the comment above).
	select {
	case <-readDone:
	case <-time.After(10 * time.Second):
		ts.Fatalf("blockandsignal: %s never closed stderr after signalling", hookCmd)
	}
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
