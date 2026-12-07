package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// F-56: Begin counts the attempt before it is evaluated, so concurrent
// attempts cannot all pass the check before any of them is counted.
func TestBackoffBeginIsAtomic(t *testing.T) {
	b := &Backoff{Free: 3, Base: time.Minute, Max: time.Hour}
	var admitted atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 60 {
		wg.Go(func() {
			<-start
			if b.Begin("k") == 0 {
				admitted.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if n := admitted.Load(); n != 4 {
		t.Fatalf("%d attempts admitted, want the 3 free ones and 1 more", n)
	}
	// Undo takes back an attempt that turned out not to be a failure.
	u := &Backoff{Free: 1, Base: time.Minute, Max: time.Hour}
	u.Begin("k")
	u.Begin("k")
	if u.Wait("k") == 0 {
		t.Fatal("second counted attempt must delay")
	}
	u.Undo("k")
	if u.Wait("k") != 0 {
		t.Fatal("undone attempt must lift the delay it caused")
	}
	u.Undo("k")
	u.Undo("k") // never below zero
	if u.Begin("k") != 0 || u.Wait("k") != 0 {
		t.Fatal("one free attempt after undoing everything")
	}
}

// F-56: waiting for a hashing slot respects the request context.
func TestVerifyPasswordContextGivesUpWhenBusy(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	for range cap(hashSlots) {
		hashSlots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ok, err := VerifyPasswordContext(ctx, h, "correct horse battery")
	for range cap(hashSlots) {
		<-hashSlots
	}
	if ok || !errors.Is(err, ErrBusy) {
		t.Fatalf("ok=%v err=%v, want ErrBusy", ok, err)
	}
	if ok, err := VerifyPasswordContext(context.Background(), h, "correct horse battery"); !ok || err != nil {
		t.Fatalf("free slots: ok=%v err=%v", ok, err)
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected format: %s", h)
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("salt must be random")
	}
	if !VerifyPassword(h, "correct horse battery") || VerifyPassword(h, "correct horse batterz") || VerifyPassword(h, "") {
		t.Fatal("verification is wrong")
	}
	for _, bad := range []string{
		"", "plain", "$argon2i$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA", "$argon2id$v=19$m=99999999,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=0,p=2$c2FsdA$aGFzaA", "$argon2id$v=19$m=65536,t=3,p=2$!!$aGFzaA",
	} {
		if VerifyPassword(bad, "x") {
			t.Errorf("malformed hash %q verified", bad)
		}
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestRoles(t *testing.T) {
	order := []string{RoleViewer, RoleOperator, RoleAdmin}
	for i, have := range order {
		for j, need := range order {
			if RoleAtLeast(have, need) != (i >= j) {
				t.Errorf("RoleAtLeast(%s, %s)", have, need)
			}
		}
	}
	if RoleAtLeast("", RoleViewer) || RoleAtLeast("root", RoleViewer) || RoleAtLeast(RoleAdmin, "") || RoleAtLeast(RoleAdmin, "x") {
		t.Error("unknown roles must never pass")
	}
}

func TestLimiter(t *testing.T) {
	l := &Limiter{Max: 3, Window: 50 * time.Millisecond}
	for i := 0; i < 3; i++ {
		if l.Blocked("a") || !l.Hit("a") {
			t.Fatalf("attempt %d should pass", i)
		}
	}
	if !l.Blocked("a") || l.Hit("a") {
		t.Fatal("fourth attempt should be blocked")
	}
	if l.Blocked("b") || !l.Hit("b") {
		t.Fatal("keys are independent")
	}
	l.Reset("a")
	if l.Blocked("a") {
		t.Fatal("reset")
	}
	l.Hit("a")
	l.Hit("a")
	l.Hit("a")
	time.Sleep(60 * time.Millisecond)
	if l.Blocked("a") || !l.Hit("a") {
		t.Fatal("window should have expired")
	}
}

func TestUsernames(t *testing.T) {
	for _, ok := range []string{"admin", "j.doe", "ops@example.org", "A-1_b"} {
		if !ValidUsername(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a\nb", "é", strings.Repeat("a", 65), "a:b"} {
		if ValidUsername(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if Subject(" Admin ") != "local:admin" {
		t.Error("subject")
	}
}

func TestBackoff(t *testing.T) {
	b := &Backoff{Free: 2, Base: 20 * time.Millisecond, Max: 100 * time.Millisecond}
	b.Fail("a")
	b.Fail("a")
	if b.Wait("a") != 0 {
		t.Fatal("the first failures are free")
	}
	b.Fail("a")
	if w := b.Wait("a"); w <= 0 || w > 20*time.Millisecond {
		t.Fatalf("first delay %v", w)
	}
	b.Fail("a")
	b.Fail("a")
	b.Fail("a")
	b.Fail("a")
	if w := b.Wait("a"); w <= 60*time.Millisecond || w > 100*time.Millisecond {
		t.Fatalf("delay must grow and be capped: %v", w)
	}
	if b.Wait("b") != 0 {
		t.Fatal("keys are independent")
	}
	time.Sleep(110 * time.Millisecond)
	if b.Wait("a") != 0 {
		t.Fatal("never a permanent block: after the delay the key may try again")
	}
	b.Success("a")
	b.Fail("a")
	if b.Wait("a") != 0 {
		t.Fatal("a success clears the history")
	}
}

// F-04: memory is bounded by eviction, never by refusing new keys.
func TestBoundedMemoryEvictsOldest(t *testing.T) {
	b := &Backoff{Free: 0, Base: time.Minute, Max: time.Hour, MaxKeys: 3}
	for _, k := range []string{"k1", "k2", "k3", "k4", "k5"} {
		b.Fail(k)
		time.Sleep(time.Millisecond)
	}
	if len(b.entries) != 3 || b.Wait("k1") != 0 || b.Wait("k5") == 0 {
		t.Fatalf("want the 3 most recent keys kept, got %d", len(b.entries))
	}
	old := limiterMaxEntries
	limiterMaxEntries = 3
	defer func() { limiterMaxEntries = old }()
	l := &Limiter{Max: 1, Window: time.Minute}
	for _, k := range []string{"k1", "k2", "k3", "k4", "k5"} {
		if !l.Hit(k) {
			t.Fatalf("a new key was refused because the table is full: %s", k)
		}
	}
	if len(l.entries) > 3 {
		t.Fatalf("limiter grew to %d entries", len(l.entries))
	}
}

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		p := GeneratePassword()
		if len(p) != 23 || CheckPassword(p) != nil || strings.Count(p, "-") != 3 || strings.ContainsAny(p, "01lIoO") {
			t.Fatalf("one-time password %q", p)
		}
		if seen[p] {
			t.Fatal("repeated one-time password")
		}
		seen[p] = true
	}
}

func TestOIDCSubject(t *testing.T) {
	for in, want := range map[string]string{
		"Alice":             "oidc:alice",
		"alice@example.com": "oidc:alice@example.com",
		"Jean Dupont":       "oidc:jean_dupont",
		"":                  "oidc:user",
		"x/../y":            "oidc:x_.._y",
	} {
		if got := OIDCSubject(in); got != want {
			t.Errorf("OIDCSubject(%q) = %q, want %q", in, got, want)
		}
	}
	if got := OIDCSubject(strings.Repeat("a", 100)); len(got) != len("oidc:")+64 {
		t.Errorf("long name not cut: %d", len(got))
	}
}
