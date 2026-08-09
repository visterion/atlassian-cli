package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/transport"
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
// adapts config.ExecSpec into this at the call site.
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
	email      string
	configPath string

	once   sync.Once
	token  string
	stderr string // redacted, spec §4.5
	err    error
}

// NewExec builds an Authenticator that sources its credential from an
// external command instead of the keyring or a stored refresh token.
// configPath is the config.yml file whose permissions are checked before
// the command ever runs (spec §4.3/§4.7): if it is group- or
// world-writable, execution is refused, because whoever can write that
// file could otherwise choose a command that runs as the calling user.
//
// Caching is process-local only (spec §4.3): the command runs at most once
// per execAuthenticator instance, on the first Apply call, and the result
// is kept in memory only — it never reaches the keyring or the config, so
// it bypasses the §4.4 store and the §4.6 cross-process lock entirely.
func NewExec(cfg ExecConfig, scheme ExecScheme, email, configPath string) Authenticator {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultExecTimeout
	}
	return &execAuthenticator{cfg: cfg, scheme: scheme, email: email, configPath: configPath}
}

func (e *execAuthenticator) Kind() string { return "exec" }

func (e *execAuthenticator) Apply(r *http.Request) error {
	e.once.Do(func() { e.token, e.err = e.run() })
	if e.err != nil {
		return e.err
	}
	switch e.scheme {
	case ExecBasic:
		return applyBasic(r, e.email, e.token)
	default:
		r.Header.Set("Authorization", "Bearer "+e.token)
		return nil
	}
}

// applyBasic mirrors apiToken.Apply so the exec-sourced token is
// indistinguishable on the wire from a token read from the keyring.
func applyBasic(r *http.Request, email, token string) error {
	return NewAPIToken(email, token).Apply(r)
}

// LastStderr returns the most recently captured child stderr, already
// redacted (spec §4.5). It is exported for observability/testing; nothing
// requires a caller to read it.
func (e *execAuthenticator) LastStderr() string { return e.stderr }

// run executes the configured command exactly once and returns the bare
// token from its stdout, trailing whitespace trimmed (spec §4.3).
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

	cmd := exec.CommandContext(ctx, e.cfg.Command, e.cfg.Args...)
	cmd.WaitDelay = execWaitDelay
	cmd.Env = append(os.Environ(), envPairs(e.cfg.Env)...)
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
	if token != "" {
		transport.RegisterSecret(token)
	}
	// The child's stderr is redacted before it is kept around or surfaced
	// anywhere, including in the error messages built below (spec §4.5) —
	// otherwise the exec path would be a hole in the redaction guarantee.
	e.stderr = transport.Redact(stderr.String())

	if ctx.Err() == context.DeadlineExceeded {
		return "", exitcode.NewAuth(fmt.Errorf("credential_exec command %q timed out after %s%s", e.cfg.Command, timeout, stderrSuffix(e.stderr)))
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
			return "", exitcode.NewAuth(fmt.Errorf("credential_exec command %q failed: %s%s", e.cfg.Command, exitErr, stderrSuffix(e.stderr)))
		}
		return "", exitcode.NewError(fmt.Errorf("credential_exec command %q could not be run: %w", e.cfg.Command, runErr))
	}

	if token == "" {
		return "", exitcode.NewAuth(fmt.Errorf("credential_exec command %q produced no output%s", e.cfg.Command, stderrSuffix(e.stderr)))
	}
	return token, nil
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

// checkConfigPermissions refuses to proceed if the config file backing
// credential_exec is writable by anyone other than its owner (spec §4.3,
// §4.7): credential_exec is a code-execution path, and whoever can write
// that file could otherwise point it at a command that runs as the
// invoking user. An empty path skips the check — it means the caller has
// no config file to check against (e.g. a unit test exercising the
// authenticator directly).
func checkConfigPermissions(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return exitcode.NewError(fmt.Errorf("checking permissions of %s before running credential_exec: %w", path, err))
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return exitcode.NewError(fmt.Errorf("refusing to run credential_exec: %s is group- or world-writable (mode %o); credential_exec runs an arbitrary command, and whoever can write that file could choose one that runs as you", path, perm))
	}
	return nil
}
