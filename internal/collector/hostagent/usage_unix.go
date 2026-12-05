//go:build unix

package hostagent

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func processUsage() (time.Duration, uint64) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0
	}
	cpu := time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	if runtime.GOOS == "linux" {
		// Current resident set (statm, in pages), not the peak.
		if b, err := os.ReadFile("/proc/self/statm"); err == nil {
			if f := strings.Fields(string(b)); len(f) >= 2 {
				if pages, err := strconv.ParseUint(f[1], 10, 64); err == nil {
					return cpu, pages * uint64(os.Getpagesize())
				}
			}
		}
	}
	return cpu, 0
}
