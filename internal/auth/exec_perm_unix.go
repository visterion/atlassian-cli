//go:build !windows

package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// checkPathPermissions is the POSIX half of the credential_exec permission
// check (spec §4.3, §4.7). Refuses unless *both* the config file and its
// containing directory are:
//
//   - not a symlink (os.Lstat, not os.Stat — a symlinked config.yml could
//     point the check at an innocuous 0600 file while atl's own read,
//     which does follow the link, loads something else entirely);
//   - not group- or world-writable;
//   - owned by the user running atl.
//
// The directory check exists because config.Load/Save creates the config
// directory with MkdirAll(0o700) (internal/config/store.go), which does
// *not* narrow an already-existing directory's permissions and does not
// check its owner. Without checking the directory too, someone who can
// write ~/.config/atl — but not config.yml itself, which might already be
// 0600 — can simply replace config.yml wholesale with their own file
// naming the command that runs as the invoking user: verbatim the attack
// this whole check exists to prevent.
func checkPathPermissions(path string) error {
	if err := checkOwnerOnly(path); err != nil {
		return err
	}
	return checkOwnerOnly(filepath.Dir(path))
}

func checkOwnerOnly(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return exitcode.NewError(fmt.Errorf("checking permissions of %s before running credential_exec: %w", path, err))
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return exitcode.NewError(fmt.Errorf("refusing to run credential_exec: %s is a symlink; credential_exec requires a real file, not one that can be repointed elsewhere", path))
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return exitcode.NewError(fmt.Errorf("refusing to run credential_exec: %s is group- or world-writable (mode %o); credential_exec runs an arbitrary command, and whoever can write it — or its directory — could choose one that runs as you", path, perm))
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(stat.Uid) != os.Getuid() {
			return exitcode.NewError(fmt.Errorf("refusing to run credential_exec: %s is not owned by the current user; credential_exec runs an arbitrary command, and a foreign owner could replace it with one that runs as you", path))
		}
	}
	return nil
}
