package store_test

import (
	"context"
	"testing"

	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/server/testdb"
)

func TestMigrateAndTypes(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	var id string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ($1) returning id", "s").Scan(&id); err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := pool.QueryRow(ctx, "select array_agg(id) from sites where id = any($1::uuid[])",
		[]string{id}).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != id || len(id) != 36 {
		t.Fatalf("uuid round trip: %q %v", id, ids)
	}
	var zone *string
	if err := pool.QueryRow(ctx, "select null::uuid").Scan(&zone); err != nil || zone != nil {
		t.Fatalf("null uuid: %v %v", zone, err)
	}
	var n int
	if err := pool.QueryRow(ctx, "select count(*) from retention").Scan(&n); err != nil || n != 16 {
		t.Fatalf("retention rows: %d %v", n, err)
	}
	if _, err := pool.Exec(ctx, "insert into sites (name) values ($1)", "s"); !store.IsCode(err, "23505") {
		t.Fatalf("want unique violation, got %v", err)
	}
}
