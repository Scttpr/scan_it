// Package version holds the build version, set at link time.
package version

// Version is overridden with -ldflags "-X scanit.local/scanit/internal/version.Version=...".
var Version = "dev"
