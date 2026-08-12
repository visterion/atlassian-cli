package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// defaultExecTimeout is the timeout applied when credential_exec.timeout is
// unset or zero (spec §4.3).
const defaultExecTimeout = 10 * time.Second

// execWaitDelay bounds how long Run waits for the command's stdout/stderr
// pipes to drain after the process has been killed on timeout. Without it,
// a command that itself forked a grandchild (e.g. a shell script whose
// last-but-one statement backgrounds something) can leave that grandchild
// holding the pipe's write end open, and Cmd.Wait blocks until the
// grandchild exits on its own — silently defeating the configured timeout.
// See https://pkg.go.dev/os/exec#Cmd.WaitDelay.
//
// This is not a spec requirement; it is a finding from measurement. Without
// it, a 100ms-timeout test against a script whose grandchild slept 5s took
// the full 5s, not 100ms — confirmed by a mutation that removed the field
// and stayed green until this comment's test started asserting an upper
// bound tight enough to catch it.
const execWaitDelay = 500 * time.Millisecond

// ExecConfig is the parsed shape of config.yml's credential_exec block
// (spec §4.3):
//
//	credential_exec:
//	  command: /usr/local/bin/atl-cred      # required, absolute path
//	  args: ["--product", "jira"]           # optional
//	  env: { VAULT_ADDR: "https://…" }      # optional, extends the inherited environment
//	  timeout: 10s                          # optional, default 10s
//
// It is a value type independent of package config so this package does not
// have to import config purely to describe a command line; internal/cmd
// adapts config.ExecSpec into it at the call site.
type ExecConfig struct {
	Command string
	Args    []string
	Env     map[string]string
	Timeout time.Duration
}

// ExecScheme selects which Authorization scheme the token read from the
// exec command's stdout is wrapped in. The scheme is never inferred from
// the command's own output — there is no JSON envelope and no expiry, the
// exec contract is deliberately just a bare token (spec §4.3) — it is a
// property of the product's configured credential_kind: Basic with the
// context's email for api-token, Bearer for the OAuth kinds.
type ExecScheme int

const (
	// ExecBasic wraps the token as Basic auth using the context's email,
	// exactly like NewAPIToken. Used when the product's credential_kind is
	// api-token.
	ExecBasic ExecScheme = iota
	// ExecBearer wraps the token as a bearer token. Used when the
	// product's credential_kind is one of the OAuth kinds.
	ExecBearer
)

// execAuthenticator runs a configured command and reads a bare credential
// from its stdout (spec §4.3). It is the connection point for Vault, a
// TPM, a hardware token, or a later ssh-agent style broker (spec §4.8).
type execAuthenticator struct {
	cfg        ExecConfig
	scheme     ExecScheme
	kind       string // the configured credential_kind: api-token, atlassian-oauth or bitbucket-oauth
	email      string
	configPath string
	stderrOut  io.Writer

	mu    sync.Mutex
	token string
	ok    bool // true once run has produced a usable token
}

// NewExec builds an Authenticator that sources its credential from an
// external command instead of the keyring or a stored refresh token.
//
// kind is the *configured* credential_kind (api-token, atlassian-oauth or
// bitbucket-oauth) — see Kind's doc comment for why this matters: it is
// not "exec".
//
// configPath is the config.yml file whose permissions are checked before
// the command ever runs (spec §4.3/§4.7): if it or its directory is
// group- or world-writable, or not owned by the calling user, execution is
// refused — whoever can write either could otherwise point it at a command
// that runs as the calling user.
//
// stderrOut receives the command's stderr, redacted, after every run
// (success or failure), so the promise that "the child's stderr is passed
// through" (spec §4.3) is not merely something a caller *could* inspect —
// it actually happens. A nil stderrOut discards it (a test that does not
// care can pass nil).
//
// Caching is process-local only (spec §4.3): a successful run's result is
// kept in memory for the lifetime of this authenticator and never reaches
// the keyring or the config, so it bypasses the §4.4 store and the §4.6
// cross-process lock entirely. A *failed* run is not cached — a transient
// failure (the broker was briefly unreachable, the TPM was busy) must not
// become permanent for the rest of the process merely because the first
// Apply call hit it.
func NewExec(cfg ExecConfig, scheme ExecScheme, kind, email, configPath string, stderrOut io.Writer) Authenticator {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultExecTimeout
	}
	if stderrOut == nil {
		stderrOut = io.Discard
	}
	return &execAuthenticator{cfg: cfg, scheme: scheme, kind: kind, email: email, configPath: configPath, stderrOut: stderrOut}
}

// Kind reports the *configured* credential_kind (api-token, atlassian-oauth
// or bitbucket-oauth), not "exec". This is deliberate and load-bearing:
// auth.Probe (spec §4.3's classic/scoped disambiguation) dispatches on
// Kind() to decide whether a credential is probeable at all, and an
// exec-sourced api-token credential — the spec's own flagship example, a
// hand-written Vault config with no recorded token_base — must reach that
// probe exactly like a store-backed one. Reporting "exec" here made the
// probe reject it outright ("probe only applies to api-token credentials,
// got \"exec\""), which meant the example in §4.2 could not complete a
// single request. Source reports the "exec" half of that distinction.
func (e *execAuthenticator) Kind() string { return e.kind }

// Source reports where this authenticator's credential comes from, as
// opposed to Kind's scheme. Not part of the Authenticator interface;
// nothing but observability and tests need it.
func (e *execAuthenticator) Source() string { return "exec" }

func (e *execAuthenticator) Apply(r *http.Request) error {
	e.mu.Lock()
	if !e.ok {
		token, err := e.run()
		if err != nil {
			e.mu.Unlock()
			return err
		}
		e.token = token
		e.ok = true
	}
	token := e.token
	e.mu.Unlock()

	switch e.scheme {
	case ExecBasic:
		return applyBasic(r, e.email, token)
	case ExecBearer:
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	default:
		// Not reachable through NewExec's two exported constants; guards
		// against a future third constant being added without teaching
		// Apply about it, which would otherwise silently fall back to
		// Bearer for a scheme nobody chose.
		return exitcode.NewError(fmt.Errorf("credential_exec: unknown ExecScheme %d", e.scheme))
	}
}

// applyBasic mirrors apiToken.Apply so the exec-sourced token is
// indistinguishable on the wire from a token read from the keyring.
func applyBasic(r *http.Request, email, token string) error {
	return NewAPIToken(email, token).Apply(r)
}

// run executes the configured command exactly once per successful call and
// returns the bare token from its stdout, trailing whitespace trimmed
// (spec §4.3).
func (e *execAuthenticator) run() (string, error) {
	if err := checkConfigPermissions(e.configPath); err != nil {
		return "", err
	}
	if e.cfg.Command == "" {
		return "", exitcode.NewError(fmt.Errorf("credential_exec has no command configured"))
	}
	if !filepath.IsAbs(e.cfg.Command) {
		return "", exitcode.NewError(fmt.Errorf("credential_exec.command %q must be an absolute path", e.cfg.Command))
	}

	timeout := e.cfg.Timeout
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// e.cfg.Command/Args are credential_exec by design (spec §4.3/§4.7):
	// checkConfigPermissions above already refused to reach this line
	// unless config.yml and its directory are owner-only, which is what
	// stands in for gosec's usual "don't exec a variable" concern here --
	// the variable is the feature.
	cmd := exec.CommandContext(ctx, e.cfg.Command, e.cfg.Args...) // #nosec G204 -- credential_exec's whole purpose; gated by checkConfigPermissions above
	cmd.WaitDelay = execWaitDelay
	// The child inherits a *sanitized* copy of the environment, not the
	// raw one: ATL_TOKEN, ATL_{PRODUCT}_TOKEN and ATL_STORE_PASSPHRASE are
	// exactly the secrets credential_exec exists to avoid handling (spec
	// §4.7's own threat class is environment inheritance to child
	// processes), and a broker running as a separate OS user (§4.8's
	// recommended hardening) must not receive its invoker's secrets as a
	// starting gift.
	cmd.Env = append(sanitizeInheritedEnv(), envPairs(e.cfg.Env)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()

	// The token is registered for redaction *before* stderr is inspected,
	// not after: a command that echoes its own token to stderr (e.g. for
	// its own debug logging) would otherwise leak it in the very same
	// invocation that produced it, because Redact can only mask a secret
	// it already knows about (spec §4.5, test 53). A command that fails
	// without ever producing a token registers nothing here, which is the
	// correct limit of what redaction can do — it cannot mask what was
	// never captured.
	token := strings.TrimRight(stdout.String(), " \t\r\n")
	// A token atl cannot mask is a token that must not be printed anywhere,
	// and the child's stderr is the one place it demonstrably shows up: the
	// reviewer's proof of I-3 was a helper echoing its own seven-character
	// token to stderr. Registration cannot help there (RegisterSecret
	// ignores anything below the floor), so the passthrough below is
	// withheld instead, and validateToken refuses the run a few lines on.
	usable := token == "" || transport.Maskable(token)
	if token != "" && usable {
		transport.RegisterSecret(token)
	}
	// The child's stderr is redacted before it is kept around or surfaced
	// anywhere, including in the error messages built below (spec §4.5) —
	// otherwise the exec path would be a hole in the redaction guarantee.
	// transport.Redact only masks values it has been told about (via
	// RegisterSecret above, or elsewhere in the process) and, per its own
	// doc comment, never touches anything shorter than 8 characters — a
	// short token leaking here is a limit of the guarantee, not a bug in
	// this call site.
	stderrText := transport.Redact(stderr.String())
	if !usable {
		// Withheld wholesale rather than filtered: the credential is below
		// the masking floor by definition, so there is no filter that could
		// be trusted to remove it (final review I-3).
		if stderrText != "" {
			fmt.Fprintf(e.stderrOut, "credential_exec (%s): its stderr was withheld: the command produced a credential too short for atl to mask, and its own output could quote it\n", e.cfg.Command)
		}
		stderrText = ""
	} else if stderrText != "" {
		fmt.Fprintf(e.stderrOut, "credential_exec (%s): %s\n", e.cfg.Command, stderrText)
	}

	if ctx.Err() == context.DeadlineExceeded {
		return "", exitcode.NewAuth(fmt.Errorf("credential_exec command %q timed out after %s%s", e.cfg.Command, timeout, stderrSuffix(stderrText)))
	}
	if runErr != nil {
		// exec.Cmd.Run returns an *exec.Error (not *exec.ExitError) when
		// the command could not even be started — a nonexistent path, a
		// non-executable file, and so on. That is a misconfiguration
		// (exit 1); a command that started and then exited non-zero is a
		// credential that could not be obtained (exit 4). Distinguishing
		// on the error type, not on a string, is what keeps this
		// classification correct across platforms.
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			return "", exitcode.NewAuth(fmt.Errorf("credential_exec command %q failed: %s%s", e.cfg.Command, exitErr, stderrSuffix(stderrText)))
		}
		return "", exitcode.NewError(fmt.Errorf("credential_exec command %q could not be run: %w", e.cfg.Command, runErr))
	}

	if token == "" {
		return "", exitcode.NewAuth(fmt.Errorf("credential_exec command %q produced no output%s", e.cfg.Command, stderrSuffix(stderrText)))
	}
	if err := validateToken(token); err != nil {
		return "", err
	}
	return token, nil
}

// validateToken rejects a token containing a control character. This is
// the least-trusted input on the whole path — an external command's stdout
// — and an embedded CR or LF would otherwise fail opaquely deep inside
// net/http's header writer (or, worse, attempt a header/response split)
// instead of being reported as the credential problem it is.
//
// It also rejects a token too short for transport.Redact to mask (final
// review I-3). The alternative was lowering the redaction floor, and that
// cannot be made to work: a value of four or five characters is
// indistinguishable from an ordinary word in the text around it, word
// boundaries do not help inside base64(email + ":" + token) where the
// masking has to bite, and over-redaction would corrupt output that has
// nothing to do with the credential. Refusing is the only form of the
// promise that holds — no credential enters the process that atl cannot
// mask in its own output — and it costs nothing real: an Atlassian API
// token is ~192 bits of base64 and an OAuth token far longer, so nothing a
// working setup produces is anywhere near this floor.
func validateToken(token string) error {
	for _, r := range token {
		if r < 0x20 || r == 0x7f {
			return exitcode.NewAuth(fmt.Errorf("credential_exec command produced a token containing a control character, which cannot be used in an HTTP header"))
		}
	}
	if !transport.Maskable(token) {
		return exitcode.NewAuth(fmt.Errorf("credential_exec command produced a %d-character token, and atl refuses a credential shorter than %d characters: it could not mask such a value in its own output (spec §4.5) without corrupting unrelated text, so it would be a secret atl is unable to keep", len(token), transport.MinSecretLen))
	}
	return nil
}

func stderrSuffix(stderr string) string {
	if stderr == "" {
		return ""
	}
	return fmt.Sprintf(" (stderr: %s)", stderr)
}

func envPairs(env map[string]string) []string {
	pairs := make([]string, 0, len(env))
	for k, v := range env {
		pairs = append(pairs, k+"="+v)
	}
	return pairs
}

// secretEnvVars are the exact keys stripped from the inherited environment
// before a credential_exec command runs (spec §4.7). ATL_STORE_PASSPHRASE
// unlocks the encrypted file store (spec §2.5); ATL_TOKEN and the
// per-product ATL_*_TOKEN variables are bare credentials. None of them are
// credential_exec's business — it is the mechanism for cases where those
// don't apply at all.
var secretEnvVars = map[string]bool{
	"ATL_TOKEN":            true,
	"ATL_STORE_PASSPHRASE": true,
}

// sanitizeInheritedEnv returns os.Environ() with every atl-secret variable
// removed: the exact names in secretEnvVars, plus any ATL_*_TOKEN
// (ATL_JIRA_TOKEN, ATL_CONFLUENCE_TOKEN, ATL_BITBUCKET_TOKEN, and any
// future product added the same way).
func sanitizeInheritedEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if secretEnvVars[key] {
			continue
		}
		if strings.HasPrefix(key, "ATL_") && strings.HasSuffix(key, "_TOKEN") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// checkConfigPermissions refuses to proceed if the config file backing
// credential_exec — or its containing directory — is unsafe to trust (spec
// §4.3, §4.7): credential_exec is a code-execution path, and whoever can
// write either could point it at a command that runs as the invoking user.
// The platform-specific half of the check (checkPathPermissions) lives in
// exec_perm_unix.go / exec_perm_windows.go. An empty path skips the check
// entirely — it means the caller has no config file to check against (e.g.
// a unit test exercising the authenticator directly).
func checkConfigPermissions(path string) error {
	if path == "" {
		return nil
	}
	return checkPathPermissions(path)
}
