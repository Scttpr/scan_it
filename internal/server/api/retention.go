package api

import (
	"context"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/tasks"
)

// retentionService shows the retention periods and what the retention task
// last removed (proto/scanit/v1/retention.proto). Read-only: periods are
// changed with `scanit-server admin retention set`. Admin, audited.
type retentionService struct{ a *API }

func (s retentionService) ListRetention(ctx context.Context, _ *connect.Request[scanitv1.ListRetentionRequest]) (*connect.Response[scanitv1.ListRetentionResponse], error) {
	list, err := tasks.ListRetention(ctx, s.a.pool)
	if err != nil {
		return nil, s.a.internal(ctx, "list retention", err)
	}
	out := make([]*scanitv1.RetentionClass, 0, len(list))
	for _, c := range list {
		pb := &scanitv1.RetentionClass{
			Name: c.Name, Days: int32(c.Days), MinDays: int32(c.Min), MaxDays: int32(c.Max), Prunes: c.Prunes, //nolint:gosec // bounded by the table check and the registry
			LastRemoved: c.LastRemoved, LastPartitions: c.LastPartitions,
		}
		if c.LastRun != nil {
			pb.LastRun = ts(*c.LastRun)
		}
		out = append(out, pb)
	}
	return connect.NewResponse(&scanitv1.ListRetentionResponse{Classes: out}), nil
}
