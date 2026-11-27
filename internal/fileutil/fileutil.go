package fileutil

import (
	"os"
	"path/filepath"
)

// WriteAtomic writes data to path via a temporary file in the same directory
// and a rename, so an interrupted run never leaves a truncated file behind.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // nolint: errcheck // no-op after a successful rename

	if _, err := tmp.Write(data); err != nil {
		tmp.Close() // nolint: errcheck
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close() // nolint: errcheck
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
