package config

import (
	"strings"
	"testing"
	"time"
)

func TestLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	release, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		r2, err := LockTimeout(dir, 200*time.Millisecond)
		if err == nil {
			r2()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("two processes acquired the rotation lock; that revokes the grant")
		}
		// I-1: the timeout branch used to be unreachable behind a generic
		// "context deadline exceeded" wrap, which no longer told the user
		// this was contention from another atl process rather than a real
		// failure. Pin the actual message, the same way
		// TestNewerVersionAborts pins its error content.
		msg := err.Error()
		if !strings.Contains(msg, "another atl process is holding the credential lock") {
			t.Fatalf("contention must say another atl process holds the lock, got: %v", err)
		}
		if !strings.Contains(msg, dir) {
			t.Fatalf("contention error must name the lock directory, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second lock attempt hung instead of timing out")
	}
	release()
}
