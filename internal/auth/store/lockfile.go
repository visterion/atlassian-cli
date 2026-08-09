package store

import (
	"context"
	"fmt"
	"time"

	"github.com/gofrs/flock"
)

const fileLockTimeout = 15 * time.Second

// withFileLock serialises the read-modify-write sequence around a
// credential file across processes, mirroring internal/config.Lock's
// rationale: the atomic temp-file-plus-rename write already makes a single
// write durable and race-free against a reader, but it does nothing to stop
// two writers each holding their own in-memory snapshot from each
// overwriting the whole file in turn — the second writer's rename wins and
// silently discards whatever the first writer added (e.g. one atl auth
// login racing another, or a login racing a token refresh). fn is expected
// to reload the current on-disk state before mutating and persisting it, so
// it always builds on the latest write rather than a stale snapshot taken
// at Open time.
func withFileLock(path string, fn func() error) error {
	fl := flock.New(path + ".lock")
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
