//go:build windows || plan9

package config

// syncDir is a no-op on Windows and Plan 9 (N-2): syncing a *directory*
// handle there returns an error (Windows' FlushFileBuffers gives
// ERROR_ACCESS_DENIED for a directory HANDLE; Plan 9 doesn't support it
// either), even though the preceding os.Rename already succeeded and the
// file's own contents are already durable via tmp.Sync(). Treating that as
// a Save failure would report an error for a config change that actually
// landed. Only the rename's durability against a power loss is at stake
// here, and degrading that silently on these platforms is the correct
// trade-off — do not "fix" this back to a real fsync call.
func syncDir(dir string) error { return nil }
