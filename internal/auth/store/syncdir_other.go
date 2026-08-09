//go:build windows || plan9

package store

// syncDir is a no-op on Windows and Plan 9: fsyncing a *directory* handle
// there fails (Windows' FlushFileBuffers returns ERROR_ACCESS_DENIED for a
// directory HANDLE; Plan 9 doesn't support it either), even though the
// preceding os.Rename already succeeded and the file's own contents are
// already durable via tmp.Sync(). Only the rename's durability against a
// power loss is at stake here, and degrading that silently on these
// platforms is the correct trade-off.
func syncDir(dir string) error { return nil }
