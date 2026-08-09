package store

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// plaintextStore is the "insecure" store mode: a JSON file with no
// encryption at all. It exists only for scenarios where the operator
// explicitly opts out of both the OS keyring and the passphrase-protected
// file store (spec §4.4) — Open never selects it implicitly.
type plaintextStore struct {
	mu   sync.Mutex
	path string
	data map[string]string
}

func openPlaintext(path string) (Store, error) {
	p := &plaintextStore{path: path, data: map[string]string{}}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := withFileRLock(p.path, p.reloadLocked); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *plaintextStore) Get(k string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := withFileRLock(p.path, p.reloadLocked); err != nil {
		return "", err
	}
	v, ok := p.data[k]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (p *plaintextStore) Set(k, v string) error {
	if len(v) > MaxBlobBytes {
		return ErrTooBig
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return withFileLock(p.path, func() error {
		if err := p.reloadLocked(); err != nil {
			return err
		}
		p.data[k] = v
		return p.persistLocked()
	})
}

func (p *plaintextStore) Delete(k string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return withFileLock(p.path, func() error {
		if err := p.reloadLocked(); err != nil {
			return err
		}
		delete(p.data, k)
		return p.persistLocked()
	})
}

func (p *plaintextStore) List(prefix string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := withFileRLock(p.path, p.reloadLocked); err != nil {
		return nil, err
	}
	var out []string
	for k := range p.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// reloadLocked re-reads the file from disk into p.data, called with p.mu
// and the cross-process file lock both held. See fileStore.reloadLocked for
// why this matters: without it, a concurrent writer's change is silently
// discarded by the next Set/Delete's wholesale rewrite.
func (p *plaintextStore) reloadLocked() error {
	raw, err := os.ReadFile(p.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", p.path, err)
	}
	var data map[string]string
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("parsing %s: %w", p.path, err)
	}
	p.data = data
	return nil
}

func (p *plaintextStore) persistLocked() error {
	out, err := json.Marshal(p.data)
	if err != nil {
		return err
	}
	return atomicWriteOwnerOnly(p.path, out)
}
