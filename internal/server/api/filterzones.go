package api

import (
	"context"

	"github.com/jackc/pgx/v5"

	"scanit.local/scanit/internal/filter"
)

// checkFilterZones refuses a zone: term naming no zone of the site (of any
// site when site is empty) and no zone kind. Zone names are resolved in SQL,
// so without this a typo silently matches nothing.
func (a *API) checkFilterZones(ctx context.Context, site string, q *filter.Query) error {
	if !q.HasZoneTerms() {
		return nil
	}
	rows, err := a.pool.Query(ctx, `select distinct name from zones where $1 = '' or site_id::text = $1 order by name limit 1000`, site)
	if err != nil {
		return a.internal(ctx, "list zone names", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return a.internal(ctx, "list zone names", err)
	}
	if err := q.CheckZones(names); err != nil {
		return filterError(err)
	}
	return nil
}
