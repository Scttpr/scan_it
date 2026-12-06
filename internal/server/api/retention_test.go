package api

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/tasks"
)

// The retention list is for admins, audited, and shows the last run.
func TestListRetention(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	if _, err := operator.Retain.ListRetention(ctx, connect.NewRequest(&scanitv1.ListRetentionRequest{})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("operator: %v", err)
	}
	h.exec("insert into audit_log (at, actor, action) values (now() - interval '400 days', 'a', 'old')")
	if _, err := tasks.Retention(ctx, h.pool, time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := admin.Retain.ListRetention(ctx, connect.NewRequest(&scanitv1.ListRetentionRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	classes := resp.Msg.GetClasses()
	if len(classes) != len(tasks.RetentionClasses) || classes[0].GetName() != "observations" {
		t.Fatalf("classes: %d, first %q", len(classes), classes[0].GetName())
	}
	var audit *scanitv1.RetentionClass
	for _, c := range classes {
		if c.GetName() == "audit_log" {
			audit = c
		}
	}
	if audit == nil || audit.GetDays() != 365 || audit.GetMinDays() != 180 || audit.GetLastRun() == nil || audit.GetLastRemoved() != 1 || audit.GetPrunes() == "" {
		t.Fatalf("audit_log class: %v", audit)
	}
	if h.count("audit_log where action = 'ListRetention' and (detail->>'ok')::bool") != 1 ||
		h.count("audit_log where action = 'ListRetention' and detail->>'code' = 'permission_denied'") != 1 {
		t.Error("the read and the refusal are audited")
	}
}
