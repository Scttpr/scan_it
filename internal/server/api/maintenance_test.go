package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
)

func oneOff(site, zone, label string, from, to time.Time) *scanitv1.MaintenanceWindow {
	return &scanitv1.MaintenanceWindow{
		SiteId: site, ZoneId: zone, Label: label,
		Schedule: &scanitv1.MaintenanceWindow_OneOff{OneOff: &scanitv1.OneOffWindow{StartsAt: timestamppb.New(from), EndsAt: timestamppb.New(to)}},
	}
}

// otScanZone adds a non-passive OT zone opted in to scanning.
func otScanZone(t *testing.T, h *harness, admin *userClient, site string) string {
	t.Helper()
	z, err := admin.Admin.UpsertZone(context.Background(), connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		SiteId: site, Name: "cell-b", Kind: scanitv1.ZoneKind_ZONE_KIND_OT, PurdueLevel: 2, Cidrs: []string{"192.168.20.0/24"},
	}}))
	if err != nil {
		t.Fatal(err)
	}
	id := z.Msg.GetZone().GetId()
	h.exec("update zones set allowed_cidrs = cidrs where id = $1", id)
	return id
}

func TestMaintenanceWindowRoles(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator, viewer := h.as("admin"), h.as("operator"), h.as("viewer")
	s := h.site(admin)
	now := time.Now()
	w := oneOff(s.id, s.cell, "firmware update", now.Add(time.Hour), now.Add(2*time.Hour))

	if _, err := operator.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{Window: w})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("operator upsert: %v", err)
	}
	created, err := admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{Window: w}))
	if err != nil {
		t.Fatal(err)
	}
	id := created.Msg.GetWindow().GetId()
	if created.Msg.GetWindow().GetCreatedBy() == "" {
		t.Error("the creator is recorded")
	}
	if h.count("audit_log where action = 'UpsertMaintenanceWindow' and target = $1 and (detail->>'ok')::bool", id) != 1 {
		t.Error("upsert is audited")
	}
	if h.count("audit_log where action = 'UpsertMaintenanceWindow' and detail->>'code' = 'permission_denied'") != 1 {
		t.Error("the refused operator call is audited")
	}
	list, err := viewer.Maint.ListMaintenanceWindows(ctx, connect.NewRequest(&scanitv1.ListMaintenanceWindowsRequest{SiteId: s.id}))
	if err != nil || len(list.Msg.GetWindows()) != 1 {
		t.Fatalf("viewer list: %v %v", list, err)
	}
	var cell *scanitv1.ZoneWindowState
	for _, z := range list.Msg.GetZones() {
		switch z.GetZoneId() {
		case s.cell:
			cell = z
		case s.office:
			if z.GetRequiresWindow() || !z.GetRequirementIsDefault() {
				t.Errorf("an IT zone does not require a window by default: %v", z)
			}
		}
	}
	if cell == nil || !cell.GetRequiresWindow() || !cell.GetRequirementIsDefault() || cell.GetOpenUntil() != nil || cell.GetNextStart() == nil {
		t.Errorf("OT zone state: %v", cell)
	}
	if _, err := viewer.Maint.DeleteMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.DeleteMaintenanceWindowRequest{Id: id})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer delete: %v", err)
	}
	if _, err := operator.Maint.SetZoneWindowRequirement(ctx, connect.NewRequest(&scanitv1.SetZoneWindowRequirementRequest{
		ZoneId: s.cell, Requirement: scanitv1.WindowRequirement_WINDOW_REQUIREMENT_NOT_REQUIRED,
	})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("operator requirement: %v", err)
	}
	if _, err := admin.Maint.DeleteMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.DeleteMaintenanceWindowRequest{Id: id})); err != nil {
		t.Fatal(err)
	}
	if h.count("maintenance_windows") != 0 || h.count("audit_log where action = 'DeleteMaintenanceWindow' and target = $1", id) != 1 {
		t.Error("delete removes the window and is audited")
	}
	// The whole service needs the CSRF header, like AdminService.
	resp := admin.post("/"+scanitv1connect.MaintenanceServiceName+"/ListMaintenanceWindows", map[string]string{"siteId": s.id}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("without the CSRF header: %s", resp.Status)
	}
}

func TestMaintenanceWindowValidation(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	s := h.site(admin)
	other, err := admin.Admin.CreateSite(ctx, connect.NewRequest(&scanitv1.CreateSiteRequest{Name: "other"}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	weekly := func(days []scanitv1.Weekday, start string, minutes uint32, tz string) *scanitv1.MaintenanceWindow {
		return &scanitv1.MaintenanceWindow{
			SiteId: s.id, ZoneId: s.cell, Label: "weekly",
			Schedule: &scanitv1.MaintenanceWindow_Weekly{Weekly: &scanitv1.WeeklySchedule{Days: days, StartTime: start, DurationMinutes: minutes, TimeZone: tz}},
		}
	}
	tue := []scanitv1.Weekday{scanitv1.Weekday_WEEKDAY_TUESDAY}
	bad := map[string]*scanitv1.MaintenanceWindow{
		"no label":             oneOff(s.id, s.cell, " ", now, now.Add(time.Hour)),
		"reversed":             oneOff(s.id, s.cell, "x", now.Add(time.Hour), now),
		"too long":             oneOff(s.id, s.cell, "x", now, now.Add(40*24*time.Hour)),
		"no schedule":          {SiteId: s.id, Label: "x"},
		"no days":              weekly(nil, "02:00", 60, "UTC"),
		"unknown day":          weekly([]scanitv1.Weekday{9}, "02:00", 60, "UTC"),
		"bad clock":            weekly(tue, "2:00", 60, "UTC"),
		"no time zone":         weekly(tue, "02:00", 60, ""),
		"Local time zone":      weekly(tue, "02:00", 60, "Local"),
		"unknown zone":         weekly(tue, "02:00", 60, "Mars/Olympus"),
		"zero duration":        weekly(tue, "02:00", 0, "UTC"),
		"week+ duration":       weekly(tue, "02:00", 10081, "UTC"),
		"zone of another site": oneOff(other.Msg.GetSite().GetId(), s.cell, "x", now, now.Add(time.Hour)),
	}
	for name, w := range bad {
		if _, err := admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{Window: w})); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{
		Window: weekly([]scanitv1.Weekday{scanitv1.Weekday_WEEKDAY_SUNDAY, scanitv1.Weekday_WEEKDAY_TUESDAY}, "02:00", 120, "Europe/Paris"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	wk := got.Msg.GetWindow().GetWeekly()
	if len(wk.GetDays()) != 2 || wk.GetDays()[0] != scanitv1.Weekday_WEEKDAY_TUESDAY || wk.GetDays()[1] != scanitv1.Weekday_WEEKDAY_SUNDAY ||
		wk.GetStartTime() != "02:00" || wk.GetTimeZone() != "Europe/Paris" || wk.GetDurationMinutes() != 120 {
		t.Errorf("weekly round trip: %v", wk)
	}
	// Edit: becomes a site-wide one-off; the site cannot change.
	edit := oneOff(other.Msg.GetSite().GetId(), "", "shutdown", now, now.Add(time.Hour))
	edit.Id = got.Msg.GetWindow().GetId()
	edited, err := admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{Window: edit}))
	if err != nil {
		t.Fatal(err)
	}
	if edited.Msg.GetWindow().GetSiteId() != s.id || edited.Msg.GetWindow().GetZoneId() != "" || edited.Msg.GetWindow().GetOneOff() == nil {
		t.Errorf("edited: %v", edited.Msg.GetWindow())
	}
}

func TestActiveJobsNeedAnOpenWindow(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	s := h.site(admin)
	cellB := otScanZone(t, h, admin, s.id)
	col := h.enrol(admin, s.id, cellB, "ot-scanner")
	office := h.enrol(admin, s.id, s.office, "it-scanner")
	create := func(c *collectorClient, target string) (string, error) {
		r, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: c.id, Job: nmapJob(target)}))
		if err != nil {
			return "", err
		}
		return r.Msg.GetJobId(), nil
	}
	poll := func(c *collectorClient) *scanitv1.PollJobsResponse {
		r, err := c.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{Version: "test"}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}

	// An OT zone requires a window by default; none is defined.
	if _, err := create(col, "192.168.20.5"); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "no maintenance window is defined") {
		t.Fatalf("no window: %v", err)
	}
	// An IT zone is not affected.
	if _, err := create(office, "10.10.1.5"); err != nil {
		t.Fatalf("IT zone: %v", err)
	}
	now := time.Now()
	future, err := admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{
		Window: oneOff(s.id, cellB, "later", now.Add(3*time.Hour), now.Add(4*time.Hour)),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := create(col, "192.168.20.5"); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "next") {
		t.Fatalf("closed window: %v", err)
	}
	// A site-wide window open now applies to the zone.
	open, err := admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{
		Window: oneOff(s.id, "", "site maintenance", now.Add(-time.Hour), now.Add(time.Hour)),
	}))
	if err != nil {
		t.Fatal(err)
	}
	first, err := create(col, "192.168.20.5")
	if err != nil {
		t.Fatalf("open window: %v", err)
	}
	second, err := create(col, "192.168.20.6")
	if err != nil {
		t.Fatal(err)
	}
	// The collector receives the requirement and the occurrences.
	h.exec("update jobs set status = 'failed' where id = $1", second) // keep it out of this poll
	msg := poll(col)
	if len(msg.GetJobs()) != 1 || msg.GetJobs()[0].GetId() != first {
		t.Fatalf("handed out: %v", msg.GetJobs())
	}
	p := msg.GetPolicy()
	if !p.GetActiveRequiresWindow() || len(p.GetActiveWindows()) != 2 || !p.GetActiveWindows()[0].GetStart().AsTime().Before(now) {
		t.Fatalf("policy windows: %v", p)
	}
	if p := poll(office).GetPolicy(); p.GetActiveRequiresWindow() {
		t.Fatalf("IT policy requires a window: %v", p)
	}
	// The window closes before the collector picks up the next job: it is
	// refused at hand-out, not kept for a later window.
	h.exec("update jobs set status = 'pending', error = '', finished_at = null where id = $1", second)
	if _, err := admin.Maint.DeleteMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.DeleteMaintenanceWindowRequest{Id: open.Msg.GetWindow().GetId()})); err != nil {
		t.Fatal(err)
	}
	if msg := poll(col); len(msg.GetJobs()) != 0 {
		t.Fatalf("handed out outside the window: %v", msg.GetJobs())
	}
	if st := h.str("select status from jobs where id = $1", second); st != "rejected" {
		t.Fatalf("status %s", st)
	}
	if e := h.str("select error from jobs where id = $1", second); !strings.Contains(e, "maintenance window") {
		t.Fatalf("error %q", e)
	}

	// The requirement can be switched off explicitly (audited) and back to
	// the default.
	set := func(zone string, r scanitv1.WindowRequirement) *scanitv1.ZoneWindowState {
		resp, err := admin.Maint.SetZoneWindowRequirement(ctx, connect.NewRequest(&scanitv1.SetZoneWindowRequirementRequest{ZoneId: zone, Requirement: r}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg.GetZone()
	}
	if z := set(cellB, scanitv1.WindowRequirement_WINDOW_REQUIREMENT_NOT_REQUIRED); z.GetRequiresWindow() || z.GetRequirementIsDefault() {
		t.Fatalf("not required: %v", z)
	}
	if _, err := create(col, "192.168.20.5"); err != nil {
		t.Fatalf("requirement off: %v", err)
	}
	if h.count(`audit_log where action = 'SetZoneWindowRequirement' and target = $1 and (detail->>'requires_window_before')::bool
		and not (detail->>'requires_window')::bool`, cellB) != 1 {
		t.Error("switching the requirement off is audited with both values")
	}
	if z := set(cellB, scanitv1.WindowRequirement_WINDOW_REQUIREMENT_DEFAULT); !z.GetRequiresWindow() || !z.GetRequirementIsDefault() || z.GetNextStart() == nil {
		t.Fatalf("default for OT: %v", z)
	}
	// An IT zone can be made to require one.
	set(s.office, scanitv1.WindowRequirement_WINDOW_REQUIREMENT_REQUIRED)
	if _, err := create(office, "10.10.1.5"); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("IT zone with a requirement: %v", err)
	}
	if _, err := admin.Maint.SetZoneWindowRequirement(ctx, connect.NewRequest(&scanitv1.SetZoneWindowRequirementRequest{ZoneId: s.office})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("unspecified requirement: %v", err)
	}
	_ = future
}

// Concurrent creations cannot exceed MaxWindowsPerSite: the count is taken
// under a lock on the site.
func TestWindowLimitHoldsUnderConcurrency(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	s := h.site(admin)
	prev := MaxWindowsPerSite
	MaxWindowsPerSite = 3
	t.Cleanup(func() { MaxWindowsPerSite = prev })
	now := time.Now()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 20 {
		wg.Go(func() {
			<-start
			_, _ = admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{
				Window: oneOff(s.id, "", "w", now.Add(time.Duration(i)*time.Hour), now.Add(time.Duration(i+1)*time.Hour)),
			}))
		})
	}
	close(start)
	wg.Wait()
	if n := h.count("maintenance_windows where site_id = $1", s.id); n != 3 {
		t.Fatalf("%d windows, want the limit of 3", n)
	}
}

// F-55: an OT zone that requires a window, nested inside an IT zone that
// does not, cannot be scanned outside its windows by the IT zone's
// collector: not at CreateJob, not at hand-out, and the collector receives
// the OT zone's range and windows to enforce the rule again. The OT zone's
// denied subnets apply to the IT collector too.
func TestNestedWindowedZoneCannotBeScannedThroughOuterZone(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	s := h.site(admin) // office: 10.10.0.0/16, opted in 10.10.0.0/20, no window needed
	z, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		SiteId: s.id, Name: "press-line", Kind: scanitv1.ZoneKind_ZONE_KIND_OT, PurdueLevel: 1, Cidrs: []string{"10.10.2.0/24"},
	}}))
	if err != nil {
		t.Fatal(err)
	}
	ot := z.Msg.GetZone().GetId()
	// The OT zone opts its range in itself (F-62), so the window is what decides.
	h.exec("update zones set denied_cidrs = '{10.10.2.128/25}', allowed_cidrs = '{10.10.2.0/24}' where id = $1", ot)
	office := h.enrol(admin, s.id, s.office, "it-scanner")
	create := func(target string) (string, error) {
		r, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: office.id, Job: nmapJob(target)}))
		if err != nil {
			return "", err
		}
		return r.Msg.GetJobId(), nil
	}
	if _, err := create("10.10.1.5"); err != nil {
		t.Fatalf("IT target: %v", err)
	}
	if _, err := create("10.10.2.5"); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), `"press-line"`) {
		t.Fatalf("OT target with no window: %v", err)
	}
	if _, err := create("10.10.0.0/22"); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("wide target covering the OT range: %v", err)
	}
	if _, err := create("10.10.2.200"); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "denied subnet") {
		t.Fatalf("OT denied subnet: %v", err)
	}
	now := time.Now()
	w, err := admin.Maint.UpsertMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.UpsertMaintenanceWindowRequest{
		Window: oneOff(s.id, ot, "press stop", now.Add(-time.Hour), now.Add(time.Hour)),
	}))
	if err != nil {
		t.Fatal(err)
	}
	job, err := create("10.10.2.5")
	if err != nil {
		t.Fatalf("OT window open: %v", err)
	}
	// The window closes before hand-out: refused.
	if _, err := admin.Maint.DeleteMaintenanceWindow(ctx, connect.NewRequest(&scanitv1.DeleteMaintenanceWindowRequest{Id: w.Msg.GetWindow().GetId()})); err != nil {
		t.Fatal(err)
	}
	r, err := office.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{Version: "test"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range r.Msg.GetJobs() {
		if j.GetId() == job {
			t.Fatal("OT job handed out with the OT window closed")
		}
	}
	if st := h.str("select status from jobs where id = $1", job); st != "rejected" {
		t.Fatalf("status %s", st)
	}
	// The collector's policy carries the OT range, with no occurrence, and
	// the OT zone's denied subnet.
	p := r.Msg.GetPolicy()
	if p.GetActiveRequiresWindow() {
		t.Fatal("the IT zone itself does not require a window")
	}
	wr := p.GetWindowedRanges()
	if len(wr) != 1 || wr[0].GetZoneName() != "press-line" || len(wr[0].GetCidrs()) != 1 || wr[0].GetCidrs()[0] != "10.10.2.0/24" || len(wr[0].GetActiveWindows()) != 0 {
		t.Fatalf("windowed ranges %v", wr)
	}
	if !slices.Contains(p.GetDeniedCidrs(), "10.10.2.128/25") {
		t.Fatalf("denied %v", p.GetDeniedCidrs())
	}
	if st := r.Msg.GetServerTime(); st == nil || st.AsTime().Sub(now).Abs() > time.Minute {
		t.Fatalf("server_time %v", st)
	}
}

// F-62: a zone nested in the IT zone's opt-in is only scannable where it
// opts in itself: refused at CreateJob, refused again at hand-out when the
// nested zone withdraws its opt-in, and the collector receives the nested
// zone's range and opt-in to enforce the rule on its side.
func TestNestedZoneOptInIsItsOwn(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	s := h.site(admin) // office: 10.10.0.0/16, opted in 10.10.0.0/20
	z, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		SiteId: s.id, Name: "lab", Kind: scanitv1.ZoneKind_ZONE_KIND_IT, PurdueLevel: -1, Cidrs: []string{"10.10.3.0/24"},
	}}))
	if err != nil {
		t.Fatal(err)
	}
	lab := z.Msg.GetZone().GetId()
	h.exec("update zones set allowed_cidrs = '{10.10.3.0/25}' where id = $1", lab)
	office := h.enrol(admin, s.id, s.office, "it-scanner")
	create := func(target string) (string, error) {
		r, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: office.id, Job: nmapJob(target)}))
		if err != nil {
			return "", err
		}
		return r.Msg.GetJobId(), nil
	}
	if _, err := create("10.10.3.200"); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), `opted in to active scanning by zone "lab"`) {
		t.Fatalf("lab target outside the lab opt-in: %v", err)
	}
	if _, err := create("10.10.0.0/22"); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("wide target covering the lab range: %v", err)
	}
	job, err := create("10.10.3.5")
	if err != nil {
		t.Fatalf("inside the lab opt-in: %v", err)
	}
	h.exec("update zones set allowed_cidrs = '{}' where id = $1", lab)
	r, err := office.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{Version: "test"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range r.Msg.GetJobs() {
		if j.GetId() == job {
			t.Fatal("job handed out after the lab zone withdrew its opt-in")
		}
	}
	if st := h.str("select status from jobs where id = $1", job); st != "rejected" {
		t.Fatalf("status %s", st)
	}
	or := r.Msg.GetPolicy().GetOverlapRanges()
	if len(or) != 1 || or[0].GetZoneName() != "lab" || !slices.Equal(or[0].GetCidrs(), []string{"10.10.3.0/24"}) || len(or[0].GetAllowedCidrs()) != 0 {
		t.Fatalf("overlap ranges %v", or)
	}
}
