package api

import (
	"fmt"
	"strconv"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
)

func sprintf(format string, args ...any) string { return fmt.Sprintf(format, args...) }

func ts(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func tsPtr(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// fmtSscan parses a decimal id strictly (no trailing characters).
func fmtSscan(s string, out *int64) (int, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	*out = n
	return 1, err
}
