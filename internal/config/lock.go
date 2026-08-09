package config

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

const defaultLockTimeout = 15 * time.Second

// Lock serialises the read-exchange-write sequence around refresh token
// rotation across processes (spec §4.6). An atomic write alone is not enough:
// two processes redeeming the same rotating refresh token outside Atlassian's
// 10 minute leeway revokes the entire grant.
func Lock(dir string) (func(), error) { return LockTimeout(dir, defaultLockTimeout) }

func LockTimeout(dir string, timeout time.Duration) (func(), error) {
	// The lock must be acquired before Save, which is what normally creates
	// this directory. Without this, the very first run on a fresh machine
	// fails to lock a directory that doesn't exist yet and previously
	// reported that as lock contention (I-1) — a message describing the
	// wrong problem that a user would retry forever against.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating lock directory %s: %w", dir, err)
	}
	fl := flock.New(filepath.Join(dir, ".atl.lock"))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ok, err := fl.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("acquiring credential lock in %s: %w", dir, err)
	}
	if !ok {
		return nil, fmt.Errorf("another atl process is holding the credential lock in %s; timed out after %s", dir, timeout)
	}
	return func() { _ = fl.Unlock() }, nil
}
