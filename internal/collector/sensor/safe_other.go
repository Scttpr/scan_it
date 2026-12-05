//go:build !unix

package sensor

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// openRegular opens a file for reading, refusing a symbolic link or
// anything but a regular file (checked before and after opening).
func openRegular(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // G304: a Zeek log
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(fi, st) {
		_ = f.Close()
		return nil, fmt.Errorf("%s changed while it was opened", path)
	}
	return f, nil
}

// ensurePrivateDir creates dir or checks that an existing one is a real
// directory. Ownership is not checked on this platform (ACLs).
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s must be a directory, not a symbolic link", dir)
	}
	return nil
}

// TrustedPath only checks that the path is absolute and exists, and
// resolves it, on this platform: Windows access control lists are not
// inspected; restrict the directory with them.
func TrustedPath(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q must be an absolute path", p)
	}
	return filepath.EvalSymlinks(p)
}
