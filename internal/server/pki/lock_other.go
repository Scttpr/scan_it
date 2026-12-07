//go:build !unix

package pki

// lockDir is a no-op where flock does not exist: the server is supported on
// Linux; elsewhere do not run CA admin commands while the server runs.
func lockDir(string, bool) (func(), error) { return func() {}, nil }

func matchOwner(string) error { return nil }
