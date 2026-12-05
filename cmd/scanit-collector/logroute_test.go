package main

import (
	"strings"
	"testing"
)

func TestLineRouter(t *testing.T) {
	var got []string
	r := &lineRouter{emit: func(level, line string) { got = append(got, level+"|"+line) }}
	_, _ = r.Write([]byte("time=1 level=WARN msg=a\ntime=2 level=ERR"))
	_, _ = r.Write([]byte("OR msg=b\n{\"level\":\"INFO\",\"msg\":\"c\"}\nscanit-collector run: fatal\n"))
	want := []string{"WARN|time=1 level=WARN msg=a", "ERROR|time=2 level=ERROR msg=b", `INFO|{"level":"INFO","msg":"c"}`, "INFO|scanit-collector run: fatal"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q", got)
	}
	got = nil
	_, _ = r.Write([]byte(strings.Repeat("x", maxLogLine+10)))
	if len(got) != 1 || len(got[0]) != len("INFO|")+maxLogLine {
		t.Errorf("long line: %d entries", len(got))
	}
}
