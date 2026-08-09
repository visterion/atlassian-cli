package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

const fileLockTimeout = 15 * time.Second

// newFlock builds the Flock for a credential file, first ensuring the
// containing directory exists. Before the locking layer existed,
// openFile/openPlaintext returned an empty in-memory store when the config
// directory didn't exist yet, and MkdirAll inside the atomic write created
// it lazily on the first Set — the documented "create if absent" behaviour.
// Locking must not break that: creating the lock file itself needs
// somewhere to live, so this runs MkdirAll before flock.New ever touches
// the filesystem (mirrors internal/config/lock.go's LockTimeout).
func newFlock(path string) (*flock.Flock, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating credential directory %s: %w", dir, err)
	}
	return flock.New(path + ".lock"), nil
}

// withFileLock takes an exclusive, cross-process lock around a
// read-modify-write sequence on a credential file, mirroring
// internal/config.Lock's rationale: the atomic temp-file-plus-rename write
// already makes a single write durable and race-free against a reader, but
// it does nothing to stop two writers each holding their own in-memory
// snapshot from each overwriting the whole file in turn — the second
// writer's rename wins and silently discards whatever the first writer
// added (e.g. one atl auth login racing another, or a login racing a token
// refresh). fn is expected to reload the current on-disk state before
// mutating and persisting it, so it always builds on the latest write
// rather than a stale snapshot taken at Open time. Used by Set and Delete.
func withFileLock(path string, fn func() error) error {
	fl, err := newFlock(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), fileLockTimeout)
	defer cancel()
	ok, err := fl.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return fmt.Errorf("acquiring credential file lock for %s: %w", path, err)
	}
	if !ok {
		return fmt.Errorf("another atl process is holding the credential file lock for %s; timed out after %s", path, fileLockTimeout)
	}
	defer fl.Unlock()
	return fn()
}

// withFileRLock takes a shared, cross-process lock for read-only paths
// (Open's initial load, Get, List). Multiple readers — including readers in
// other atl processes — can hold this concurrently; it only excludes a
// concurrent Set/Delete's exclusive lock. Using the exclusive lock for
// reads too would serialise every atl invocation that merely reads a token
// against every other one, including unrelated processes, and would report
// a confusing lock timeout for an operation that mutates nothing.
func withFileRLock(path string, fn func() error) error {
	fl, err := newFlock(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), fileLockTimeout)
	defer cancel()
	ok, err := fl.TryRLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return fmt.Errorf("acquiring credential file read lock for %s: %w", path, err)
	}
	if !ok {
		return fmt.Errorf("another atl process is holding the credential file lock for %s; timed out after %s", path, fileLockTimeout)
	}
	defer fl.Unlock()
	return fn()
}
