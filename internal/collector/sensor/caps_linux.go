//go:build linux

package sensor

import "os"

// CheckCaptureRights applies CheckCaptureStatus to this process.
func CheckCaptureRights() error {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil // cannot tell: Zeek will report it
	}
	return CheckCaptureStatus(string(b), os.Geteuid())
}
