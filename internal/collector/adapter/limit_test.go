package adapter

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestLimitInput(t *testing.T) {
	read := func(s string, maxBytes, maxLine int64) error {
		_, err := io.ReadAll(LimitInput(strings.NewReader(s), maxBytes, maxLine))
		return err
	}
	if err := read("ab\ncd\n", 6, 2); err != nil {
		t.Errorf("within bounds: %v", err)
	}
	if err := read("ab\ncd\ne", 6, 2); !errors.Is(err, ErrInputTooLarge) {
		t.Errorf("too large: %v", err)
	}
	if err := read("ab\ncde\n", 0, 2); !errors.Is(err, ErrLineTooLong) {
		t.Errorf("line too long: %v", err)
	}
	if err := read(strings.Repeat("x", 1<<20), 0, 1000); !errors.Is(err, ErrLineTooLong) {
		t.Errorf("unterminated long line: %v", err)
	}
}
