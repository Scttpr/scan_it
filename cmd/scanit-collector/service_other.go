//go:build !windows

package main

// runService is only meaningful on Windows.
func runService([]string) (int, bool) { return 0, false }
