//go:build !windows && !darwin

package hostinv

import (
	"context"
	"fmt"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
)

func (a *Adapter) collectPlatform(context.Context, bool, *[]string) (*scanitv1.DeviceSighting, error) {
	return nil, fmt.Errorf("host inventory on %s is not supported: %w", a.cfg.GOOS, adapter.ErrNotSupported)
}
