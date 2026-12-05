package main

import (
	"bytes"
	"strings"
	"sync"
)

// lineRouter receives the collector's log output (text or JSON format) and
// hands each complete line to emit with its level ("ERROR", "WARN", "INFO",
// "DEBUG"; "INFO" when it cannot tell). Used by the Windows service, which
// has no console.
type lineRouter struct {
	mu      sync.Mutex
	partial []byte
	emit    func(level, line string)
}

const maxLogLine = 8 << 10

func (r *lineRouter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data := append(r.partial, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		r.line(string(data[:i]))
		data = data[i+1:]
	}
	if len(data) > maxLogLine {
		r.line(string(data[:maxLogLine]))
		data = data[:0]
	}
	r.partial = append(r.partial[:0], data...)
	return len(p), nil
}

func (r *lineRouter) line(s string) {
	s = strings.TrimRight(s, "\r")
	if s == "" {
		return
	}
	level := "INFO"
	for _, l := range []string{"ERROR", "WARN", "INFO", "DEBUG"} {
		if strings.Contains(s, "level="+l) || strings.Contains(s, `"level":"`+l+`"`) {
			level = l
			break
		}
	}
	r.emit(level, s)
}
