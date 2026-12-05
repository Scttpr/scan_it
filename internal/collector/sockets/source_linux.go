//go:build linux

package sockets

// NewSource returns the system's socket table source.
func NewSource(redact func(string) string) Source { return &ProcSource{Redact: redact} }
