package adapter

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// Errors of LimitInput.
var (
	ErrInputTooLarge = errors.New("input file is larger than allowed")
	ErrLineTooLong   = errors.New("input file has a line longer than allowed")
)

type limitedInput struct {
	r              io.Reader
	maxBytes, read int64
	maxLine, line  int64
}

// LimitInput bounds a file read by an adapter: it fails (instead of
// silently cutting the file) once more than maxBytes were read, or when a
// line is longer than maxLine bytes, so that a line-oriented parser such as
// encoding/csv never buffers an unbounded record. Zero disables a bound.
func LimitInput(r io.Reader, maxBytes, maxLine int64) io.Reader {
	return &limitedInput{r: r, maxBytes: maxBytes, maxLine: maxLine}
}

func (l *limitedInput) Read(p []byte) (int, error) {
	if l.maxBytes > 0 && l.read >= l.maxBytes {
		// One byte more tells a file of exactly maxBytes from a longer one.
		var one [1]byte
		if n, _ := l.r.Read(one[:]); n > 0 {
			return 0, fmt.Errorf("%w (%d bytes)", ErrInputTooLarge, l.maxBytes)
		}
		return 0, io.EOF
	}
	if l.maxBytes > 0 && int64(len(p)) > l.maxBytes-l.read {
		p = p[:l.maxBytes-l.read]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.maxLine > 0 {
		chunk := p[:n]
		for len(chunk) > 0 {
			i := bytes.IndexByte(chunk, '\n')
			if i < 0 {
				l.line += int64(len(chunk))
				break
			}
			l.line += int64(i)
			if l.line > l.maxLine {
				return 0, fmt.Errorf("%w (%d bytes)", ErrLineTooLong, l.maxLine)
			}
			l.line = 0
			chunk = chunk[i+1:]
		}
		if l.line > l.maxLine {
			return 0, fmt.Errorf("%w (%d bytes)", ErrLineTooLong, l.maxLine)
		}
	}
	return n, err
}
