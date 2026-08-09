package config

import (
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
	case <-time.After(3 * time.Second):
		t.Fatal("second lock attempt hung instead of timing out")
	}
	release()
}
