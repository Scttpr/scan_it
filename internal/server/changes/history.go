package changes

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// histCurrent is the current state of the devices $1 as device_history
// stores it. Personal devices (workstation, mobile) keep no address or name
// history unless their site opted in (§8, owner decision 1). Placeholders
// (0010) are not devices yet and have no history.
const histCurrent = `cur as (
	select d.id, d.site_id, d.first_seen, d.zone_id, d.kind,
		case when d.kind in ('workstation', 'mobile') and not s.track_personal_history then null else d.display_name end as display_name,
		d.vendor, d.model, d.os, d.firmware,
		case when d.kind in ('workstation', 'mobile') and not s.track_personal_history then null else d.primary_ip end as primary_ip,
		d.primary_mac, d.provisional, d.merged_into
	from devices d join sites s on s.id = d.site_id
	where d.id = any($1::uuid[]) and not d.placeholder)`

const histColumns = `zone_id, kind, display_name, vendor, model, os, firmware, primary_ip, primary_mac, provisional, merged_into`

const histDiffers = `(h.zone_id, h.kind, h.display_name, h.vendor, h.model, h.os, h.firmware, h.primary_ip, h.primary_mac, h.provisional, h.merged_into)
	is distinct from (c.zone_id, c.kind, c.display_name, c.vendor, c.model, c.os, c.firmware, c.primary_ip, c.primary_mac, c.provisional, c.merged_into)`

// SyncDeviceHistory brings the open device_history rows of the devices in
// line with their current display columns (called at the end of
// RefreshDevices): a changed device has its open row closed and a new one
// opened; a row opened in the same transaction is rewritten in place. A
// device that gets its first row and is not merged away is new: a
// device.appeared event is written. Running it twice changes nothing.
//
// Attribute-change events (device.changed) are phase 2: the rows are kept
// current so that phase can diff against them.
func SyncDeviceHistory(ctx context.Context, db DB, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := db.Exec(ctx, `with `+histCurrent+`
		update device_history h set (`+histColumns+`) =
			(c.zone_id, c.kind, c.display_name, c.vendor, c.model, c.os, c.firmware, c.primary_ip, c.primary_mac, c.provisional, c.merged_into)
		from cur c where h.device_id = c.id and h.valid_to is null and h.valid_from >= now() and `+histDiffers, ids); err != nil {
		return fmt.Errorf("device history: %w", err)
	}
	if _, err := db.Exec(ctx, `with `+histCurrent+`
		update device_history h set valid_to = now()
		from cur c where h.device_id = c.id and h.valid_to is null and h.valid_from < now() and `+histDiffers, ids); err != nil {
		return fmt.Errorf("device history: %w", err)
	}
	rows, err := db.Query(ctx, `with `+histCurrent+`,
		cand as (
			select c.*, not exists (select 1 from device_history p where p.device_id = c.id) as first
			from cur c where not exists (select 1 from device_history o where o.device_id = c.id and o.valid_to is null)),
		ins as (
			insert into device_history (device_id, valid_from, `+histColumns+`)
			select id, case when first then least(first_seen, now()) else now() end, `+histColumns+` from cand
			returning device_id)
		select c.id::text, c.site_id::text, coalesce(c.zone_id::text, ''), coalesce(z.kind, ''), c.kind, c.first_seen
		from cand c join ins on ins.device_id = c.id left join zones z on z.id = c.zone_id
		where c.first and c.merged_into is null`, ids)
	if err != nil {
		return fmt.Errorf("device history: %w", err)
	}
	type appeared struct {
		id, site, zone, zoneKind, kind string
		first                          time.Time
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (appeared, error) {
		var a appeared
		err := r.Scan(&a.id, &a.site, &a.zone, &a.zoneKind, &a.kind, &a.first)
		return a, err
	})
	if err != nil {
		return fmt.Errorf("device history: %w", err)
	}
	evs := make([]Event, 0, len(list))
	for _, a := range list {
		sev, why := Rate("device.appeared", Subject{ZoneKind: a.zoneKind, DeviceKind: a.kind})
		evs = append(evs, Event{
			OccurredAt: a.first, SiteID: a.site, ZoneID: a.zone, Kind: "device.appeared",
			Severity: sev, Explain: why, DeviceID: a.id, NewValue: a.kind,
		})
	}
	return Insert(ctx, db, evs)
}
