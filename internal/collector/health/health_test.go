package health

import (
	"strings"
	"testing"
	"time"
)

func TestComponent(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New("flow", func() time.Time { return now })
	var s Set
	s.Add(c)
	c.Add(5)
	now = now.Add(time.Minute)
	c.Set(true, "listening")
	st := s.Statuses()[0]
	if st.GetName() != "flow" || !st.GetHealthy() || st.GetObservations() != 5 || st.GetSince().AsTime().Unix() != 1000 || st.GetDetail() != "listening" {
		t.Errorf("%v", st)
	}
	now = now.Add(time.Minute)
	c.Set(false, "read error: \x1b[31m"+strings.Repeat("x", 500))
	st = c.Status()
	if st.GetHealthy() || st.GetSince().AsTime().Unix() != 1120 || len(st.GetDetail()) > MaxDetail || strings.Contains(st.GetDetail(), "\x1b") {
		t.Errorf("%v", st)
	}
	var nilc *Component
	nilc.Set(true, "x")
	nilc.Add(1)
}
