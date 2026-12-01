package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// WriteInitial creates a private configuration without replacing an existing path.
func WriteInitial(path, name string) error {
	c, err := NewLocal(name)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	file, err := os.CreateTemp(filepath.Dir(path), ".vaultops-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Link(file.Name(), path); err != nil {
		return fmt.Errorf("cannot create configuration without replacing an existing path: %w", err)
	}
	return nil
}
