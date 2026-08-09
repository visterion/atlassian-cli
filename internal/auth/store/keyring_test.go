package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/99designs/keyring"
)

// fakeKeyring implements keyring.Keyring without touching a real OS
// backend, so the no-silent-fallback guarantee (and the size/list
// behaviour built on top of it) can be tested regardless of what's
// available on the machine running the tests.
type fakeKeyring struct {
	items   map[string]keyring.Item
	setErr  error
	keysErr error
}

func newFakeKeyring() *fakeKeyring { return &fakeKeyring{items: map[string]keyring.Item{}} }

func (f *fakeKeyring) Get(key string) (keyring.Item, error) {
	it, ok := f.items[key]
	if !ok {
		return keyring.Item{}, keyring.ErrKeyNotFound
	}
	return it, nil
}

func (f *fakeKeyring) GetMetadata(key string) (keyring.Metadata, error) {
	return keyring.Metadata{}, keyring.ErrMetadataNotSupported
}

func (f *fakeKeyring) Set(item keyring.Item) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.items[item.Key] = item
	return nil
}

func (f *fakeKeyring) Remove(key string) error {
	if _, ok := f.items[key]; !ok {
		return keyring.ErrKeyNotFound
	}
	delete(f.items, key)
	return nil
}

func (f *fakeKeyring) Keys() ([]string, error) {
	if f.keysErr != nil {
		return nil, f.keysErr
	}
	var out []string
	for k := range f.items {
		out = append(out, k)
	}
	return out, nil
}

// withKeyringOpen injects a fake keyring.Open for the duration of a test and
// restores the real one on cleanup.
func withKeyringOpen(t *testing.T, fn func(keyring.Config) (keyring.Keyring, error)) {
	t.Helper()
	orig := keyringOpen
	keyringOpen = fn
	t.Cleanup(func() { keyringOpen = orig })
}

// TestOpenKeyringNoBackendAvailableMapsToErrUnavailable is the C-2 guard:
// when no real OS keyring backend is available (keyring.Open returns
// ErrNoAvailImpl, as it does on this machine once the file/pass/keyctl
// backends are excluded from AllowedBackends), openKeyring must report
// ErrUnavailable rather than degrading into some other error, so Open's
// "--store file or --store insecure" guidance actually fires.
func TestOpenKeyringNoBackendAvailableMapsToErrUnavailable(t *testing.T) {
	withKeyringOpen(t, func(cfg keyring.Config) (keyring.Keyring, error) {
		return nil, keyring.ErrNoAvailImpl
	})
	_, err := openKeyring()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("openKeyring() = %v, want ErrUnavailable", err)
	}
}

// TestOpenKeyringUsabilityProbeFailureMapsToErrUnavailable covers a backend
// that opens without error but is not actually usable (e.g. a stale D-Bus
// session): the Keys() probe in openKeyring must catch that too, not just a
// failure from keyring.Open itself.
func TestOpenKeyringUsabilityProbeFailureMapsToErrUnavailable(t *testing.T) {
	fk := newFakeKeyring()
	fk.keysErr = errors.New("dbus: connection closed by user")
	withKeyringOpen(t, func(cfg keyring.Config) (keyring.Keyring, error) {
		return fk, nil
	})
	_, err := openKeyring()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("openKeyring() = %v, want ErrUnavailable", err)
	}
}

// TestOpenKeyringPinsToRealOSBackendsOnly is the direct regression test for
// C-1: AllowedBackends must be an explicit, non-nil allowlist of real OS
// keyrings. A nil AllowedBackends makes keyring.Open fall through to every
// registered backend including its own unencrypted "file" backend, whose
// opener never fails — silently writing tokens to disk unencrypted instead
// of reporting ErrUnavailable.
func TestOpenKeyringPinsToRealOSBackendsOnly(t *testing.T) {
	var got []keyring.BackendType
	withKeyringOpen(t, func(cfg keyring.Config) (keyring.Keyring, error) {
		got = cfg.AllowedBackends
		return newFakeKeyring(), nil
	})
	if _, err := openKeyring(); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("AllowedBackends must be pinned explicitly; nil means \"try every backend\", including the library's own file/pass backends")
	}
	disallowed := []keyring.BackendType{keyring.FileBackend, keyring.PassBackend, keyring.KeyCtlBackend}
	for _, d := range disallowed {
		for _, b := range got {
			if b == d {
				t.Fatalf("AllowedBackends must not include %s (we provide our own file store deliberately): %v", d, got)
			}
		}
	}
}

// TestOpenNamesBothWaysOutWhenKeyringUnavailable pins the guidance message
// Open produces when the default "keyring" mode can't be satisfied.
func TestOpenNamesBothWaysOutWhenKeyringUnavailable(t *testing.T) {
	withKeyringOpen(t, func(cfg keyring.Config) (keyring.Keyring, error) {
		return nil, keyring.ErrNoAvailImpl
	})
	_, err := Open(Selection{Mode: "keyring"})
	if err == nil {
		t.Fatal("expected an error when no OS keyring is available")
	}
	msg := err.Error()
	if !strings.Contains(msg, "--store file") || !strings.Contains(msg, "--store insecure") {
		t.Fatalf("error must name both ways out, got: %v", msg)
	}
}

func TestKeyringSetMapsBackendSizeErrorToErrTooBig(t *testing.T) {
	fk := newFakeKeyring()
	fk.setErr = errors.New("CredWrite: the stub received bad data (blob too big for wincred)")
	withKeyringOpen(t, func(cfg keyring.Config) (keyring.Keyring, error) {
		return fk, nil
	})
	s, err := openKeyring()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("atl:a:jira:access", "short"); !errors.Is(err, ErrTooBig) {
		t.Fatalf("Set() = %v, want ErrTooBig", err)
	}
}

func TestKeyringBlobTooBigIsReported(t *testing.T) {
	fk := newFakeKeyring()
	withKeyringOpen(t, func(cfg keyring.Config) (keyring.Keyring, error) {
		return fk, nil
	})
	s, err := openKeyring()
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, MaxBlobBytes+1)
	for i := range big {
		big[i] = 'x'
	}
	if err := s.Set("atl:a:jira:access", string(big)); !errors.Is(err, ErrTooBig) {
		t.Fatalf("oversized blob: %v, want ErrTooBig", err)
	}
}

func TestKeyringListIsSorted(t *testing.T) {
	fk := newFakeKeyring()
	withKeyringOpen(t, func(cfg keyring.Config) (keyring.Keyring, error) {
		return fk, nil
	})
	s, err := openKeyring()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"atl:z:jira:access", "atl:a:jira:access", "atl:m:jira:access"} {
		if err := s.Set(k, "tok"); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.List("atl:")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"atl:a:jira:access", "atl:m:jira:access", "atl:z:jira:access"}
	if len(got) != len(want) {
		t.Fatalf("List = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("List = %v, want sorted %v", got, want)
		}
	}
}
