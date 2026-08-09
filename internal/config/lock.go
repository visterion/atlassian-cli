package config

import (
	"context"
	"fmt"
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
	fl := flock.New(filepath.Join(dir, ".atl.lock"))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ok, err := fl.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil || !ok {
		return nil, fmt.Errorf("another atl process is holding the credential lock; try again shortly")
	}
	return func() { _ = fl.Unlock() }, nil
}
