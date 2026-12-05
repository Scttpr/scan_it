//go:build !linux && !windows && !darwin

package sockets

import (
	"context"
	"errors"
)

// NewSource returns a source that reports the platform as unsupported.
func NewSource(func(string) string) Source { return unsupported{} }

type unsupported struct{}

func (unsupported) Snapshot(context.Context) (Snapshot, error) {
	return Snapshot{}, errors.New("sockets: the socket table is not supported on this platform")
}
