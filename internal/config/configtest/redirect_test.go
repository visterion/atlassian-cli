package configtest_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/config/configtest"
)

// TestDirMatchesConfigPath is the guard that makes Dir's hand-written
// mirror of os.UserConfigDir trustworthy: it applies Env, asks the real
// config.Path() where the file goes, and requires Dir to have said the
// same. It runs on ubuntu-latest, windows-latest and macos-latest in CI,
// so the platform whose rule Dir gets wrong is the platform that fails.
//
// Delete the darwin branch in Dir and this fails on macOS with
// ".../Library/Application Support/atl" against ".../atl"; drop HOME from
// Env and it fails there too, because config.Path() then still resolves
// under the runner's real home.
func TestDirMatchesConfigPath(t *testing.T) {
	base := t.TempDir()
	for k, v := range configtest.Env(base) {
		t.Setenv(k, v)
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := filepath.Dir(path), configtest.Dir(base); got != want {
		t.Fatalf("config.Path() lives in %q, configtest.Dir says %q", got, want)
	}
}

// TestRedirectCreatesTheDirectory covers the other half of Redirect: the
// directory exists afterwards, and config.Path() points into it.
func TestRedirectCreatesTheDirectory(t *testing.T) {
	dir := configtest.Redirect(t)

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Redirect did not create %s: %v", dir, err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", dir)
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != dir {
		t.Fatalf("config.Path() is %q, outside the redirected %q", path, dir)
	}
}
