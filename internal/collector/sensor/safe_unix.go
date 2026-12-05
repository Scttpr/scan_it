//go:build unix

package sensor

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openRegular opens a file for reading without following a symbolic link
// in its last component, and refuses anything but a regular file.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a Zeek log, opened without following links
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("%s is not a regular file", path)
		}
		return nil, err
	}
	return f, nil
}

func owner(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// ensurePrivateDir creates dir (mode 0700) or checks an existing one: a resolved
// directory, not a symbolic link, owned by the collector's user. Files are
// only ever deleted inside such a directory.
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
	if uid, ok := owner(fi); ok && int(uid) != os.Geteuid() {
		return fmt.Errorf("%s belongs to another user (uid %d)", dir, uid)
	}
	return os.Chmod(dir, 0o700) //nolint:gosec // G302: a private directory needs its search bit
}

// maxTrustedFiles bounds the walk of a package directory.
const maxTrustedFiles = 20000

// trustedOwner is the only owner accepted for what Zeek loads: root. A path
// owned by the collector's own user is refused, so that a compromised
// collector cannot change the code Zeek runs.
var trustedOwner uint32

// TrustedPath checks a path that becomes code inside Zeek
// (--sensor-zeek-load, --sensor-zeek-plugin-dir) and returns it resolved;
// the resolved path is what must be loaded. Every component of the path as
// given is examined with Lstat (a symbolic link is accepted only when it and
// the directory holding it pass the same rules), then the resolved path,
// each of its parents, and every file below it must be owned by root and
// not writable by group or others. A parent may be world-writable only when
// it is sticky and owned by root (/tmp): nobody else can then rename our
// entries. Symbolic links inside a package directory are refused.
func TrustedPath(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q must be an absolute path", p)
	}
	p = filepath.Clean(p)
	check := func(path string, fi fs.FileInfo, parent bool) error {
		uid, ok := owner(fi)
		if ok && uid != 0 && uid != trustedOwner {
			return fmt.Errorf("%s belongs to uid %d: what Zeek loads must belong to root", path, uid)
		}
		if parent && fi.Mode()&fs.ModeSticky != 0 && fi.IsDir() {
			return nil // sticky and root-owned: entries cannot be replaced
		}
		if fi.Mode()&fs.ModeSymlink == 0 && fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s is writable by group or others (mode %s)", path, fi.Mode().Perm())
		}
		return nil
	}
	// The path as given, component by component.
	cur := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(p, string(filepath.Separator)), string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if err := check(cur, fi, cur != p); err != nil {
			return "", err
		}
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	// The resolved path's parents.
	for dir := filepath.Dir(resolved); ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if err := check(dir, fi, true); err != nil {
			return "", err
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	// The resolved path and everything below it.
	n := 0
	err = filepath.WalkDir(resolved, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if n++; n > maxTrustedFiles {
			return fmt.Errorf("%s holds more than %d files", resolved, maxTrustedFiles)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link inside a trusted directory", path)
		}
		return check(path, fi, false)
	})
	if err != nil {
		return "", err
	}
	return resolved, nil
}
