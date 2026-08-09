//go:build !windows && !plan9

package store

import "os"

// syncDir fsyncs a directory entry so a completed rename survives a power
// loss, not just becomes atomic against other processes reading the file.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
