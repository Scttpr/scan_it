package api

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
)

// F-56: a burst of concurrent wrong current passwords from one session is
// not evaluated in full: each attempt is counted before the slow hash, so
// only the free attempts and one more reach it.
func TestChangeMyPasswordConcurrentGuessesAreThrottled(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Config{})
	v := h.as("viewer")
	const n = 60
	var evaluated, throttled, other atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range n {
		wg.Go(func() {
			<-start
			_, err := v.Users.ChangeMyPassword(ctx, connect.NewRequest(&scanitv1.ChangeMyPasswordRequest{
				CurrentPassword: "wrong guess 123456", NewPassword: "a brand new password",
			}))
			switch code(err) {
			case connect.CodeInvalidArgument:
				evaluated.Add(1)
			case connect.CodeResourceExhausted:
				throttled.Add(1)
			default:
				other.Add(1)
				t.Logf("other: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	if got := evaluated.Load(); got > 4 {
		t.Errorf("%d concurrent guesses evaluated, want at most the 3 free ones and 1 more", got)
	}
	if throttled.Load()+evaluated.Load() != n || other.Load() != 0 {
		t.Errorf("evaluated %d, throttled %d, other %d", evaluated.Load(), throttled.Load(), other.Load())
	}
	// The right password, once the delay is lifted, still works and clears
	// the history.
	h.api.passwordBackoff.Success(auth.Subject("test-viewer"))
	if _, err := v.Users.ChangeMyPassword(ctx, connect.NewRequest(&scanitv1.ChangeMyPasswordRequest{
		CurrentPassword: testPassword, NewPassword: "a brand new password",
	})); err != nil {
		t.Fatalf("right password: %v", err)
	}
}

// F-56: the same for password sign-in, which counted a failure only after
// the slow hash.
func TestLoginConcurrentGuessesAreThrottled(t *testing.T) {
	h := newHarness(t, Config{})
	h.as("admin")
	h.api.loginBackoff = &auth.Backoff{Free: 3, Base: time.Minute, Max: time.Hour}
	const n = 40
	var evaluated, throttled atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range n {
		c := h.anonymous()
		wg.Go(func() {
			<-start
			switch c.login("test-admin", "wrong password 123").StatusCode {
			case http.StatusUnauthorized:
				evaluated.Add(1)
			case http.StatusTooManyRequests:
				throttled.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if got := evaluated.Load(); got > 4 || throttled.Load() != n-got {
		t.Errorf("%d concurrent guesses evaluated, %d throttled: want at most 4 evaluated", got, throttled.Load())
	}
	// A successful sign-in takes back what it counted on the address key:
	// many users behind one address are not throttled by their own logins.
	h2 := newHarness(t, Config{})
	h2.as("viewer")
	h2.api.loginIPBackoff = &auth.Backoff{Free: 2, Base: time.Minute, Max: time.Hour}
	for i := range 5 {
		if got := h2.anonymous().login("test-viewer", testPassword).StatusCode; got != http.StatusNoContent {
			t.Fatalf("login %d: %d", i, got)
		}
	}
}
