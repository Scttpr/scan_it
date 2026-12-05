//go:build scanit_lab

package identity

import "crypto/tls"

// LabBuild reports whether this binary was built with the scanit_lab tag,
// which compiles in the --insecure-skip-verify switch. Never ship such a
// build.
const LabBuild = true

func labSkipVerify(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true //nolint:gosec // lab-only build tag; the CLI logs a loud warning
}

// LabWarning is logged whenever verification is switched off.
const LabWarning = "!!! TLS VERIFICATION IS DISABLED (--insecure-skip-verify) !!! " +
	"the server is NOT authenticated: the enrolment token, observations and job orders can be read or forged by anyone on the path; " +
	"never use this outside a lab"
