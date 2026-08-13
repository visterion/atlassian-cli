// Package configtest redirects os.UserConfigDir — and with it
// config.Path() — into a temporary directory, on every platform atl is
// released for.
//
// It exists because doing that by hand got it wrong. Tests used to set
// XDG_CONFIG_HOME and APPDATA and assume the config file landed in
// <base>/atl. That covers Linux and Windows and silently misses macOS,
// where os.UserConfigDir reads neither variable: it returns
// $HOME/Library/Application Support. When the darwin release targets were
// added and CI grew a macos-latest leg, every test that used that idiom
// failed there — some pointing at the read-only /no-home, one crashing on
// a nil *config.Context that only existed because the config file had not
// been found. The tests were wrong, not atl: os.UserConfigDir is the right
// place for a CLI's config on all three platforms.
//
// The rule now lives here once, and Dir's agreement with the real
// os.UserConfigDir is asserted by TestDirMatchesConfigPath, which runs on
// each platform in CI.
package configtest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Env returns the environment variables that make os.UserConfigDir resolve
// under base. All three are set on every platform, not just the one that
// matters there: a test that redirects the config dir also wants a $HOME
// that is not the developer's own, and setting a variable the platform
// ignores costs nothing.
func Env(base string) map[string]string {
	return map[string]string{
		"XDG_CONFIG_HOME": base, // unix other than darwin
		"APPDATA":         base, // windows
		"HOME":            base, // darwin (and a scratch home everywhere else)
	}
}

// Dir returns the directory config.Path() resolves to while Env(base) is in
// effect — i.e. the directory holding config.yml.
//
// This mirrors os.UserConfigDir's platform rules rather than calling it,
// because the caller that needs it most (the testscript harness in
// internal/cli) has to compute the path for a *child* process's
// environment and cannot mutate its own while sibling scripts run in
// parallel. TestDirMatchesConfigPath keeps the mirror honest.
func Dir(base string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(base, "Library", "Application Support", "atl")
	}
	return filepath.Join(base, "atl")
}

// Redirect points os.UserConfigDir at a fresh temporary directory for the
// duration of t, creates the config directory under it with the same
// owner-only mode atl itself uses, and returns that directory.
func Redirect(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	for k, v := range Env(base) {
		t.Setenv(k, v)
	}
	dir := Dir(base)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
