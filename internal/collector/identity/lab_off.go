//go:build !scanit_lab

package identity

import "crypto/tls"

// LabBuild reports whether this binary was built with the scanit_lab tag.
// Release builds are not: they contain no code that disables TLS
// verification.
const LabBuild = false

func labSkipVerify(*tls.Config) {}

// LabWarning is empty in release builds.
const LabWarning = ""
