package store

import (
	"errors"
	"strings"

	"github.com/99designs/keyring"
)

// serviceName is the keyring service under which every atl credential is
// stored. Combined with the "atl:" prefix in Key, this lets atl auth status
// and atl context delete --orphans enumerate exactly the entries atl owns.
const serviceName = "atl"

type keyringStore struct {
	kr keyring.Keyring
}

func openKeyring() (Store, error) {
	kr, err := keyring.Open(keyring.Config{
		ServiceName: serviceName,
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return &keyringStore{kr: kr}, nil
}

func (k *keyringStore) Get(key string) (string, error) {
	item, err := k.kr.Get(key)
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return "", ErrNotFound
		}
		return "", err
	}
	return string(item.Data), nil
}

func (k *keyringStore) Set(key, value string) error {
	if len(value) > MaxBlobBytes {
		return ErrTooBig
	}
	err := k.kr.Set(keyring.Item{
		Key:  key,
		Data: []byte(value),
	})
	if err != nil {
		return err
	}
	return nil
}

func (k *keyringStore) Delete(key string) error {
	err := k.kr.Remove(key)
	if err != nil && errors.Is(err, keyring.ErrKeyNotFound) {
		return ErrNotFound
	}
	return err
}

func (k *keyringStore) List(prefix string) ([]string, error) {
	all, err := k.kr.Keys()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, key := range all {
		if strings.HasPrefix(key, prefix) {
			out = append(out, key)
		}
	}
	return out, nil
}
