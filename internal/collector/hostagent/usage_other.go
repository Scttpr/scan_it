//go:build !unix && !windows

package hostagent

import "time"

func processUsage() (time.Duration, uint64) { return 0, 0 }
