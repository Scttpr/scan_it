//go:build unix

package pki

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockDir takes an advisory lock on the data directory itself: exclusive
// for the admin commands that change the CA files, shared for a server
// reloading them, so a reload never sees a rotation half done. No lock file
// is created, so an admin command run as another user leaves nothing behind
// the service cannot open.
func lockDir(dir string, exclusive bool) (func(), error) {
	d, err := os.Open(dir) //nolint:gosec // the operator's data directory
	if err != nil {
		return nil, fmt.Errorf("lock data directory: %w", err)
	}
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(d.Fd()), how); err != nil { //nolint:gosec // a file descriptor fits an int
		_ = d.Close()
		return nil, fmt.Errorf("lock data directory: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(d.Fd()), syscall.LOCK_UN) //nolint:gosec // as above
		_ = d.Close()
	}, nil
}

// matchOwner gives a file created by an admin command run as root the owner
// of its directory, so that the service (with systemd's DynamicUser, an
// unprivileged user) can read the CA files a rotation wrote.
func matchOwner(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if err := os.Lchown(path, int(sys.Uid), int(sys.Gid)); err != nil {
		return fmt.Errorf("give %s the data directory's owner: %w", filepath.Base(path), err)
	}
	return nil
}
