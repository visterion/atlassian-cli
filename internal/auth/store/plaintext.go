package store

import (
	"encoding/json"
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
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &plaintextStore{path: path, data: map[string]string{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var data map[string]string
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}
	return &plaintextStore{path: path, data: data}, nil
}

func (p *plaintextStore) Get(k string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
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
	p.data[k] = v
	return p.persistLocked()
}

func (p *plaintextStore) Delete(k string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.data, k)
	return p.persistLocked()
}

func (p *plaintextStore) List(prefix string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for k := range p.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (p *plaintextStore) persistLocked() error {
	out, err := json.Marshal(p.data)
	if err != nil {
		return err
	}
	return atomicWriteOwnerOnly(p.path, out)
}
