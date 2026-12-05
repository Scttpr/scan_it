package sensor

import (
	"errors"
	"strconv"
	"strings"
)

// Linux capability bits needed to capture.
const (
	capNetAdmin = 12
	capNetRaw   = 13
)

// errNoCapture explains what to do instead.
const captureAlternative = "the supported production layout is a separate Zeek service with its own capture rights, " +
	"and the collector following its logs with --sensor-logs; --sensor-interface is for labs and one-off captures"

// CheckCaptureStatus decides, from the text of /proc/self/status and the
// effective uid, whether a Zeek started by this process can ever capture.
// It refuses the two cases where it certainly cannot:
//   - the capability bounding set lacks CAP_NET_RAW or CAP_NET_ADMIN (no
//     process started from here can gain them, root or not);
//   - no_new_privs is set and the process does not hold the capabilities
//     itself (as root, or as ambient capabilities): file capabilities on the
//     Zeek binary are then ignored by the kernel.
//
// Otherwise Zeek may capture (through file capabilities), and reports
// clearly when it cannot.
func CheckCaptureStatus(status string, euid int) error {
	fields := map[string]string{}
	for _, line := range strings.Split(status, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	has := func(name string) (bool, bool) {
		v, err := strconv.ParseUint(fields[name], 16, 64)
		if err != nil {
			return false, false
		}
		return v&(1<<capNetRaw) != 0 && v&(1<<capNetAdmin) != 0, true
	}
	if bnd, ok := has("CapBnd"); ok && !bnd {
		return errors.New("the collector runs with a capability bounding set without CAP_NET_RAW and CAP_NET_ADMIN (a hardened service unit): no Zeek it starts can capture; " + captureAlternative)
	}
	eff, _ := has("CapEff")
	amb, _ := has("CapAmb")
	if euid == 0 && eff || amb {
		return nil
	}
	if fields["NoNewPrivs"] == "1" {
		return errors.New("the collector runs with no_new_privs (NoNewPrivileges=yes): the kernel ignores file capabilities on the Zeek binary, so a Zeek it starts cannot capture; " + captureAlternative)
	}
	return nil
}
