package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

func Path() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "atl", "config.yml"), nil
}

func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &File{Version: SchemaVersion, Contexts: map[string]*Context{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var generic map[string]any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	var f File
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if f.Version > SchemaVersion {
		return nil, fmt.Errorf("%s was written by a newer atl (schema version %d, this build understands %d); upgrade atl instead of letting it guess", path, f.Version, SchemaVersion)
	}
	if f.Contexts == nil {
		f.Contexts = map[string]*Context{}
	}
	f.unknown = generic
	return &f, nil
}

func (f *File) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	merged := map[string]any{}
	for k, v := range f.unknown {
		merged[k] = v
	}
	// Re-marshal the typed view and overlay it so known fields win while
	// unknown ones survive.
	typed, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	var typedMap map[string]any
	if err := yaml.Unmarshal(typed, &typedMap); err != nil {
		return err
	}
	mergeInto(merged, typedMap)

	out, err := yaml.Marshal(merged)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// mergeInto overlays src onto dst, recursing into nested maps so that an
// unknown key inside a known section survives too.
func mergeInto(dst, src map[string]any) {
	for k, v := range src {
		if sub, ok := v.(map[string]any); ok {
			if existing, ok := dst[k].(map[string]any); ok {
				mergeInto(existing, sub)
				continue
			}
		}
		dst[k] = v
	}
}
