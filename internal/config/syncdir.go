//go:build !windows && !plan9

package config

import "os"

// syncDir fsyncs a directory entry so a completed rename survives a power
// loss, not just becomes atomic against other processes reading the file.
// This is a real, meaningful fsync on the platforms it's built for.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- dir is always this process's own config directory (config.Path's os.UserConfigDir()), never attacker- or network-supplied input
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
