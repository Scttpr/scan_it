//go:build !linux

package sensor

// CheckCaptureRights has nothing to check outside Linux.
func CheckCaptureRights() error { return nil }
