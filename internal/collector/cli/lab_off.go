//go:build !scanit_lab

package cli

import "flag"

// registerInsecure does nothing in release builds: the
// --insecure-skip-verify flag does not exist.
func registerInsecure(*flag.FlagSet, *bool) {}
