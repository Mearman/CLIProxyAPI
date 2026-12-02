package sharedstate

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeFileAtomic replaces path with data so a reader, or a crash, never sees a partly written file.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	name := tmp.Name()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err = tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err = os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("restrict temporary file: %w", err)
	}
	if err = os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return nil
}
