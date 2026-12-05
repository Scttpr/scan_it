//go:build scanit_lab

package cli

import "flag"

// registerInsecure adds the lab-only switch that disables TLS verification.
func registerInsecure(fs *flag.FlagSet, v *bool) {
	fs.BoolVar(v, "insecure-skip-verify", false, "DANGEROUS, lab builds only: do not authenticate the server")
}
