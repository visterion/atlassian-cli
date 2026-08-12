package auth

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// writeScript creates a real, executable shell script at dir/name and
// returns its absolute path. Using a real child process — not a mocked
// exec.Cmd — is what actually exercises stdout capture, stderr routing and
// timeout behaviour; a mock could not prove any of the three.
func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script helper is POSIX-only")
	}
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("writing helper script: %v", err)
	}
	return path
}

// safeConfigPath returns a config file path with owner-only permissions,
// so the permission-check step in run() never blocks a test that is not
// specifically exercising that guard.
func safeConfigPath(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(path, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatalf("writing config fixture: %v", err)
	}
	return path
}

func newRequest(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	return req
}

// TestExec_StdoutTrimmedWhitespace_Basic pins the core contract: stdout
// carries the bare token, trailing whitespace trimmed, no JSON, no expiry
// (spec §4.3).
func TestExec_StdoutTrimmedWhitespace_Basic(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 's3cr3t-fixture-token\n\t '`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBasic, "api-token", "user@example.com", cfgPath, nil)
	req := newRequest(t)
	if err := a.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user@example.com:s3cr3t-fixture-token"))
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization header = %q, want %q", got, want)
	}
}

// TestExec_SchemeFromCredentialKind is spec §7 P1 test 52: the same raw
// token is wrapped as Basic (with the context email) when the caller says
// api-token, and as a bearer token when the caller says an OAuth kind — the
// scheme comes from the configured credential_kind, never from anything
// the command printed.
func TestExec_SchemeFromCredentialKind(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'shared-token'`)
	cfgPath := safeConfigPath(t, dir)

	basicAuth := NewExec(ExecConfig{Command: script}, ExecBasic, "api-token", "user@example.com", cfgPath, nil)
	reqBasic := newRequest(t)
	if err := basicAuth.Apply(reqBasic); err != nil {
		t.Fatalf("Apply (basic): %v", err)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("user@example.com:shared-token"))
	if got := reqBasic.Header.Get("Authorization"); got != wantBasic {
		t.Fatalf("api-token scheme: Authorization = %q, want %q", got, wantBasic)
	}

	bearerAuth := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "user@example.com", cfgPath, nil)
	reqBearer := newRequest(t)
	if err := bearerAuth.Apply(reqBearer); err != nil {
		t.Fatalf("Apply (bearer): %v", err)
	}
	if got, want := reqBearer.Header.Get("Authorization"), "Bearer shared-token"; got != want {
		t.Fatalf("OAuth scheme: Authorization = %q, want %q", got, want)
	}
}

// TestExec_KindReportsConfiguredCredentialKind guards C-1: Kind() must
// report the credential_kind the caller configured (api-token,
// atlassian-oauth, ...), not "exec". auth.Probe dispatches on Kind() to
// decide whether a credential is probeable, and an exec-sourced api-token
// credential with no recorded token_base — the spec's own flagship
// example, a hand-written Vault config — must reach that probe exactly
// like a store-backed api-token credential. Before this, Kind() always
// returned "exec", and Probe rejected it outright: the example in §4.2
// could not complete a single request. See probe_test.go for the
// regression test against the real auth.Probe.
func TestExec_KindReportsConfiguredCredentialKind(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	cfgPath := safeConfigPath(t, dir)

	cases := []string{"api-token", "atlassian-oauth", "bitbucket-oauth"}
	for _, kind := range cases {
		a := NewExec(ExecConfig{Command: script}, ExecBearer, kind, "", cfgPath, nil)
		if got := a.Kind(); got != kind {
			t.Fatalf("Kind() = %q, want %q", got, kind)
		}
	}
}

// TestExec_SourceIsExec guards the other half of the Kind()/Source() split:
// Source() is where "exec" now lives, for observability and tests that
// need to know the token came from a command rather than the store.
func TestExec_SourceIsExec(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "api-token", "", cfgPath, nil)
	src, ok := a.(interface{ Source() string })
	if !ok {
		t.Fatal("execAuthenticator must implement Source() string")
	}
	if got := src.Source(); got != "exec" {
		t.Fatalf("Source() = %q, want %q", got, "exec")
	}
}

// TestExec_ProcessLocalCaching guards the §4.3 promise that caching is
// process-local only: a second Apply call on the same authenticator must
// not run the command again once it has succeeded.
func TestExec_ProcessLocalCaching(t *testing.T) {
	dir := t.TempDir()
	counter := filepath.Join(dir, "calls")
	script := writeScript(t, dir, "cred.sh", `echo x >> "`+counter+`"; printf 'fixture-token-1'`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	for i := 0; i < 3; i++ {
		req := newRequest(t)
		if err := a.Apply(req); err != nil {
			t.Fatalf("Apply #%d: %v", i, err)
		}
		if got, want := req.Header.Get("Authorization"), "Bearer fixture-token-1"; got != want {
			t.Fatalf("Apply #%d: Authorization = %q, want %q", i, got, want)
		}
	}
	raw, err := os.ReadFile(counter)
	if err != nil {
		t.Fatalf("reading call counter: %v", err)
	}
	if got := strings.Count(string(raw), "x"); got != 1 {
		t.Fatalf("command ran %d times across 3 Apply calls, want exactly 1 (process-local caching)", got)
	}
}

// TestExec_FailureIsNotCached guards against sync.Once-style caching of an
// *error*: a transient failure (the broker was briefly unreachable) must
// not become permanent for the rest of the process. The script fails on
// its first invocation and succeeds on every one after, driven by a marker
// file it creates itself.
func TestExec_FailureIsNotCached(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "primed")
	script := writeScript(t, dir, "cred.sh", `if [ -f "`+marker+`" ]; then printf 'fixture-token-2'; else touch "`+marker+`"; echo transient 1>&2; exit 1; fi`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)

	if err := a.Apply(newRequest(t)); err == nil {
		t.Fatal("first Apply succeeded, want the script's transient failure")
	}
	req := newRequest(t)
	if err := a.Apply(req); err != nil {
		t.Fatalf("second Apply still failed: %v — a transient failure must not be cached permanently", err)
	}
	if got, want := req.Header.Get("Authorization"), "Bearer fixture-token-2"; got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}

// TestExec_NonZeroExit_IsExit4 guards the §4.3 exit-code contract: the
// command running and failing means the credential could not be obtained.
func TestExec_NonZeroExit_IsExit4(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `echo 'boom' 1>&2; exit 7`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded, want an error")
	}
	if got := exitcode.From(err); got != exitcode.Auth {
		t.Fatalf("exit code = %d, want %d (Auth)", got, exitcode.Auth)
	}
}

// TestExec_EmptyStdout_IsExit4 guards the §4.3 exit-code contract for a
// command that exits 0 but never produces a credential.
func TestExec_EmptyStdout_IsExit4(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `true`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded, want an error")
	}
	if got := exitcode.From(err); got != exitcode.Auth {
		t.Fatalf("exit code = %d, want %d (Auth)", got, exitcode.Auth)
	}
}

// TestExec_WhitespaceOnlyStdout_IsExit4 guards the "empty stdout" rule
// against a fixture that only satisfies it by accident: a command that
// prints nothing but whitespace must trim down to empty, not to a
// whitespace "fixture-token".
func TestExec_WhitespaceOnlyStdout_IsExit4(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf '   \n\t  '`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded, want an error")
	}
	if got := exitcode.From(err); got != exitcode.Auth {
		t.Fatalf("exit code = %d, want %d (Auth)", got, exitcode.Auth)
	}
}

// TestExec_ControlCharacterInToken_IsExit4 guards against the least-trusted
// input on the whole path: an external command's stdout. A token embedding
// a control character (here, an inner CR) must be rejected as a credential
// problem rather than left to fail opaquely inside net/http's header
// writer.
func TestExec_ControlCharacterInToken_IsExit4(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'abc\rdef'`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded with a control character in the token, want an error")
	}
	if got := exitcode.From(err); got != exitcode.Auth {
		t.Fatalf("exit code = %d, want %d (Auth)", got, exitcode.Auth)
	}
}

// TestExec_Timeout_IsExit4 guards the §4.3 exit-code contract for a
// command that runs past its timeout. The grandchild sleeps 30s — the same
// duration used by TestExec_DefaultTimeoutIsTenSeconds — so a passing
// assertion here unambiguously means the 100ms timeout fired, not that the
// process happened to finish on its own.
func TestExec_Timeout_IsExit4(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `sleep 30; printf 'too-late'`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script, Timeout: 100 * time.Millisecond}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	start := time.Now()
	err := a.Apply(newRequest(t))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Apply succeeded, want a timeout error")
	}
	if got := exitcode.From(err); got != exitcode.Auth {
		t.Fatalf("exit code = %d, want %d (Auth)", got, exitcode.Auth)
	}
	// execWaitDelay (500ms) bounds the drain wait after the kill; anything
	// near the 30s the grandchild actually sleeps means the timeout did
	// not fire and Run() waited the grandchild out instead.
	if elapsed > 2*time.Second {
		t.Fatalf("Apply took %s, the 100ms timeout was not enforced", elapsed)
	}
}

// TestDefaultExecTimeoutIsTenSeconds pins the documented default (spec
// §4.3) as a plain constant check, independent of any sleep-based timing
// test: a default silently shortened to, say, one second would still pass
// a "did it get killed before 15s" assertion.
func TestDefaultExecTimeoutIsTenSeconds(t *testing.T) {
	if defaultExecTimeout != 10*time.Second {
		t.Fatalf("defaultExecTimeout = %s, want 10s", defaultExecTimeout)
	}
}

// TestExec_DefaultTimeoutIsEnforced guards the documented default (spec
// §4.3) end to end: a command that sleeps past 10s must still be killed
// rather than hang forever when Timeout is left unset. Bounded both below
// (it must not fire early) and above (it must not fire late).
func TestExec_DefaultTimeoutIsEnforced(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode: skipping an ~10s test")
	}
	dir := t.TempDir()
	// Sleeps well past the 10s default with margin to spare, so a slow CI
	// runner cannot make an *enforced* timeout look like a natural exit.
	script := writeScript(t, dir, "cred.sh", `sleep 30; printf 'too-late'`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	start := time.Now()
	err := a.Apply(newRequest(t))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Apply succeeded, want a timeout error")
	}
	if elapsed < 9*time.Second {
		t.Fatalf("Apply took %s, fired well before the 10s default", elapsed)
	}
	if elapsed >= 12*time.Second {
		t.Fatalf("Apply took %s, the default 10s timeout was not enforced", elapsed)
	}
}

// TestExec_MissingCommand_IsExit1 guards the misconfiguration branch: a
// command that does not exist is not a credential failure, it is a setup
// mistake (spec §4.3).
func TestExec_MissingCommand_IsExit1(t *testing.T) {
	dir := t.TempDir()
	cfgPath := safeConfigPath(t, dir)
	missing := filepath.Join(dir, "does-not-exist")

	a := NewExec(ExecConfig{Command: missing}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded, want an error")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error, a misconfiguration)", got, exitcode.Error)
	}
}

// TestExec_RelativeCommand_IsExit1 guards the "absolute path required"
// half of the contract (spec §4.3).
func TestExec_RelativeCommand_IsExit1(t *testing.T) {
	dir := t.TempDir()
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: "atl-cred"}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded, want an error")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error, a misconfiguration)", got, exitcode.Error)
	}
}

// TestExec_UnknownScheme_IsError guards against ExecScheme's default arm
// silently treating any unrecognised value as Bearer. A scheme value
// nobody chose (neither exported constant) must fail loudly.
func TestExec_UnknownScheme_IsError(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecScheme(99), "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded with an unknown ExecScheme, want an error")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error)", got, exitcode.Error)
	}
}

// TestExec_StderrIsRedacted is spec §7 P1 test 53: a token the child also
// writes to stderr must come back masked, exactly like the transport-layer
// guarantee for every other output path (spec §4.5). It also pins that
// stderr is genuinely "passed through" (spec §4.3) on a *successful* run,
// via the stderrOut writer, not merely available through an unused getter.
func TestExec_StderrIsRedacted(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'super-secret-token' 1>&2; printf 'super-secret-token'`)
	cfgPath := safeConfigPath(t, dir)
	var stderrOut bytes.Buffer

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, &stderrOut)
	if err := a.Apply(newRequest(t)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	out := stderrOut.String()
	if out == "" {
		t.Fatal("stderr was not surfaced on a successful run at all")
	}
	if strings.Contains(out, "super-secret-token") {
		t.Fatalf("stderr leaked the raw token: %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("stderr was not redacted at all: %q", out)
	}
}

// TestExec_StderrRedactedOnFailure guards the same redaction rule on the
// error path, where the child's stderr is folded into the returned error
// message.
func TestExec_StderrRedactedOnFailure(t *testing.T) {
	dir := t.TempDir()
	// The command fails without ever printing a token to stdout, so
	// nothing gets registered as a secret via the success path — this
	// script instead demonstrates that a *previously registered* secret
	// (leaked to stderr by a broken command on a later run of the same
	// authenticator) is still masked in the failure message.
	script := writeScript(t, dir, "cred.sh", `if [ -f "$1.ran" ]; then printf 'known-secret-token' 1>&2; exit 3; fi; touch "$1.ran"; printf 'known-secret-token'`)
	cfgPath := safeConfigPath(t, dir)
	marker := filepath.Join(dir, "marker")

	a := NewExec(ExecConfig{Command: script, Args: []string{marker}}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	if err := a.Apply(newRequest(t)); err != nil {
		t.Fatalf("first Apply (priming the registered secret): %v", err)
	}

	// A second, independent authenticator against the same failing branch
	// of the script, now that the token is registered process-wide via
	// transport.RegisterSecret.
	b := NewExec(ExecConfig{Command: script, Args: []string{marker}}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := b.Apply(newRequest(t))
	if err == nil {
		t.Fatal("second Apply succeeded, want an error (script exits 3 on the second run)")
	}
	if strings.Contains(err.Error(), "known-secret-token") {
		t.Fatalf("error message leaked the raw token: %v", err)
	}
}

// TestExec_GroupWritableConfig_RefusesExecution is spec §7 P1 test 42:
// credential_exec is a code-execution path, and a config file that anyone
// in the group (or the world) can rewrite could point it at a command that
// runs as the invoking user.
func TestExec_GroupWritableConfig_RefusesExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits only; see TestWindowsPermissionCheckIsExplicit")
	}
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	cfgPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatalf("writing config fixture: %v", err)
	}
	// os.WriteFile's mode argument is subject to umask, which as root
	// strips group/world bits from a mode passed directly to WriteFile
	// (0664 -> 0644 under a 022 umask). Chmod applies the exact bits
	// regardless of umask, so the fixture is genuinely group-writable.
	if err := os.Chmod(cfgPath, 0o664); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded against a group-writable config, want a refusal")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error, a refusal not an auth failure)", got, exitcode.Error)
	}
}

// TestExec_WorldWritableConfig_RefusesExecution mirrors the group-writable
// guard for the world-writable case.
func TestExec_WorldWritableConfig_RefusesExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits only; see TestWindowsPermissionCheckIsExplicit")
	}
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	cfgPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatalf("writing config fixture: %v", err)
	}
	if err := os.Chmod(cfgPath, 0o606); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded against a world-writable config, want a refusal")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error, a refusal not an auth failure)", got, exitcode.Error)
	}
}

// TestExec_WritableConfigDir_RefusesExecution guards I-5: the config
// *directory* being group- or world-writable is exactly as dangerous as
// the file itself — internal/config/store.go's MkdirAll(0o700) never
// narrows an already-existing directory, so someone who can write the
// directory (but not config.yml, which may already be 0600) can replace
// config.yml wholesale with their own file, verbatim the attack this check
// exists to prevent. The file itself stays owner-only throughout.
func TestExec_WritableConfigDir_RefusesExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits only; see TestWindowsPermissionCheckIsExplicit")
	}
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	cfgDir := filepath.Join(dir, "atl-config")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgDir, 0o777); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded with a world-writable config directory, want a refusal")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error, a refusal not an auth failure)", got, exitcode.Error)
	}
}

// TestExec_SymlinkedConfig_RefusesExecution guards I-5's os.Lstat
// requirement: a symlinked config.yml must be rejected even when it
// resolves to an innocuous, owner-only, non-writable target — the point of
// checking the link itself is that atl's own config.Load call follows the
// same symlink, so verifying the target and reading the target are not
// guaranteed to be the same file over time (TOCTOU via a swapped link).
func TestExec_SymlinkedConfig_RefusesExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits only; see TestWindowsPermissionCheckIsExplicit")
	}
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	real := filepath.Join(dir, "real-config.yml")
	if err := os.WriteFile(real, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.yml")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", link, nil)
	err := a.Apply(newRequest(t))
	if err == nil {
		t.Fatal("Apply succeeded against a symlinked config, want a refusal")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error, a refusal not an auth failure)", got, exitcode.Error)
	}
}

// TestExec_OwnerOnlyConfig_Runs guards against the permission check being
// so eager that it blocks the normal case: 0600 (or narrower), owned by
// the current user, in a 0700 directory, must not be refused.
func TestExec_OwnerOnlyConfig_Runs(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'fixture-token'`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	if err := a.Apply(newRequest(t)); err != nil {
		t.Fatalf("Apply with an owner-only config: %v", err)
	}
}

// TestExec_PermissionCheckRunsBeforeExecution is I-6: a permission
// violation must prevent the command from ever starting, not merely
// surface an error after it already ran. The counter-file pattern from
// TestExec_ProcessLocalCaching proves it: if checkConfigPermissions moved
// to after cmd.Run(), this script's marker file would exist despite the
// refusal.
func TestExec_PermissionCheckRunsBeforeExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits only; see TestWindowsPermissionCheckIsExplicit")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := writeScript(t, dir, "cred.sh", `touch "`+marker+`"; printf 'fixture-token'`)
	cfgPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o666); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	if err := a.Apply(newRequest(t)); err == nil {
		t.Fatal("Apply succeeded against a world-writable config, want a refusal")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("marker file exists: the command ran despite the permission refusal (stat err = %v)", err)
	}
}

// TestExec_EnvExtendsInheritedEnvironment guards "env ergänzt die geerbte
// Umgebung" (spec §4.3): the child must see the parent's environment
// (proven here via a marker set with t.Setenv, not just PATH, which
// grep -q . on "-" would satisfy even with an empty environment) alongside
// the configured addition — asserted as the exact resulting Authorization
// header, not merely "the script printed something".
func TestExec_EnvExtendsInheritedEnvironment(t *testing.T) {
	t.Setenv("ATL_TEST_INHERITED_MARKER", "inherited-value")
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `[ "$ATL_TEST_INHERITED_MARKER" = "inherited-value" ] || { echo "marker not inherited" 1>&2; exit 1; }; printf '%s' "$VAULT_ADDR"`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script, Env: map[string]string{"VAULT_ADDR": "vault-token-xyz"}}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	req := newRequest(t)
	if err := a.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got, want := req.Header.Get("Authorization"), "Bearer vault-token-xyz"; got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}

// TestExec_ChildDoesNotInheritSecretEnvVars is I-4: ATL_TOKEN,
// ATL_{PRODUCT}_TOKEN and ATL_STORE_PASSPHRASE are exactly the secrets
// credential_exec exists as an alternative to, and §4.7 names environment
// inheritance to child processes as the threat class atl deliberately
// avoids. A broker running as its own OS user (§4.8's recommended
// hardening) must not receive its invoker's secrets as a starting gift.
func TestExec_ChildDoesNotInheritSecretEnvVars(t *testing.T) {
	t.Setenv("ATL_TOKEN", "leaked-generic-token")
	t.Setenv("ATL_JIRA_TOKEN", "leaked-product-token")
	t.Setenv("ATL_STORE_PASSPHRASE", "leaked-passphrase")
	t.Setenv("ATL_CONTEXT", "kept-non-secret") // must NOT be stripped

	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `
if [ -n "$ATL_TOKEN" ] || [ -n "$ATL_JIRA_TOKEN" ] || [ -n "$ATL_STORE_PASSPHRASE" ]; then
  echo "secret env var leaked into the child" 1>&2
  exit 1
fi
[ "$ATL_CONTEXT" = "kept-non-secret" ] || { echo "non-secret ATL_ var was stripped too" 1>&2; exit 1; }
printf 'fixture-token'
`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	if err := a.Apply(newRequest(t)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

// TestExec_ArgsPassedThrough guards that configured args reach the child
// unmodified — the documented example passes --product jira.
func TestExec_ArgsPassedThrough(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `[ "$1" = "--product" ] && [ "$2" = "jira" ] && printf 'fixture-token-ok' || (printf 'bad-args' 1>&2; exit 1)`)
	cfgPath := safeConfigPath(t, dir)

	a := NewExec(ExecConfig{Command: script, Args: []string{"--product", "jira"}}, ExecBearer, "atlassian-oauth", "", cfgPath, nil)
	if err := a.Apply(newRequest(t)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

// TestExec_TokenTooShortToMaskIsRefused is final review I-3. The redaction
// floor (transport.MinSecretLen) means a seven-character token is never
// masked, and the reviewer proved it by having a credential_exec helper
// echo one on its own stderr: it came out in full.
//
// The fix is to fail closed rather than to lower the floor, so the test
// asserts the credential never enters the process at all — Apply fails and
// no Authorization header is produced.
func TestExec_TokenTooShortToMaskIsRefused(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "cred.sh", `printf 'debug: using token sh0rtie' 1>&2; printf 'sh0rtie'`)
	cfgPath := safeConfigPath(t, dir)

	var stderr strings.Builder
	a := NewExec(ExecConfig{Command: script}, ExecBearer, "api-token", "", cfgPath, &stderr)
	req, err := http.NewRequest(http.MethodGet, "https://acme.atlassian.net/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	applyErr := a.Apply(req)
	if applyErr == nil {
		t.Fatalf("a token too short to mask must be refused, got Authorization %q", req.Header.Get("Authorization"))
	}
	if req.Header.Get("Authorization") != "" {
		t.Fatalf("nothing may be signed with a refused credential, got %q", req.Header.Get("Authorization"))
	}
	if !strings.Contains(applyErr.Error(), "8") {
		t.Fatalf("the refusal must say what the floor is, got %q", applyErr)
	}
	// And the leak the reviewer actually demonstrated: the helper echoed
	// its own short token on stderr, and atl printed it. Registration
	// cannot mask a value below the floor, so the passthrough is withheld.
	if strings.Contains(stderr.String(), "sh0rtie") {
		t.Fatalf("the unmaskable token reached stderr through the passthrough: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "withheld") {
		t.Fatalf("withholding the child's stderr must be reported, not silent: %q", stderr.String())
	}
	// One character more and the same helper is accepted: the guard is
	// about the length, not about this fixture.
	long := writeScript(t, dir, "cred2.sh", `printf 'sh0rtie8'`)
	b := NewExec(ExecConfig{Command: long}, ExecBearer, "api-token", "", cfgPath, nil)
	req2, _ := http.NewRequest(http.MethodGet, "https://acme.atlassian.net/x", nil)
	if err := b.Apply(req2); err != nil {
		t.Fatalf("a token exactly at the floor must be accepted: %v", err)
	}
	if req2.Header.Get("Authorization") != "Bearer sh0rtie8" {
		t.Fatalf("Authorization = %q", req2.Header.Get("Authorization"))
	}
}
