//go:build windows

package hostagent

import (
	"time"

	"golang.org/x/sys/windows"
)

func processUsage() (time.Duration, uint64) {
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &c, &e, &k, &u); err != nil {
		return 0, 0
	}
	ticks := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration((ticks(k) + ticks(u)) * 100), 0 // 100 ns units; RSS from the Go runtime
}
