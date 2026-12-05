//go:build windows

package main

// # Running as a Windows service
//
// Register the service with the full path quoted (a path with spaces that
// is not quoted is an unquoted-service-path vulnerability), and the event
// log source once, from an elevated prompt:
//
//	sc.exe create scanit-collector start= auto obj= LocalSystem binPath= "\"C:\Program Files\scanit\scanit-collector.exe\" run --agent --config \"C:\ProgramData\scanit\collector.json\""
//	eventcreate /ID 1 /L APPLICATION /T INFORMATION /SO scanit-collector /D "scanit-collector event source registered"
//	sc.exe start scanit-collector
//
// Errors and warnings, and the start and stop of the service, are written
// to the Application event log under the source scanit-collector. If the
// source is not registered, they go instead to
// %ProgramData%\scanit-collector\service.log (rotated at 10 MiB, one old
// file kept), together with the informational lines.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"scanit.local/scanit/internal/collector/cli"
)

// serviceName is the name the service is registered under (sc.exe create).
const serviceName = "scanit-collector"

const (
	maxServiceLog = 10 << 20
	eventID       = 1
)

func runService(args []string) (int, bool) {
	inService, err := svc.IsWindowsService()
	if err != nil || !inService {
		return 0, false
	}
	out := newServiceLog()
	defer out.close()
	h := &handler{args: args, out: out}
	if err := svc.Run(serviceName, h); err != nil {
		out.event("ERROR", "the service could not run: "+err.Error())
		return 1, true
	}
	return h.code, true
}

// serviceLog writes to the event log, or to a rotated file when the event
// source is not registered.
type serviceLog struct {
	mu   sync.Mutex
	elog *eventlog.Log
	file *os.File
	path string
}

func newServiceLog() *serviceLog {
	s := &serviceLog{}
	if l, err := eventlog.Open(serviceName); err == nil {
		s.elog = l
		return s
	}
	dir := filepath.Join(os.Getenv("ProgramData"), "scanit-collector")
	if err := os.MkdirAll(dir, 0o700); err == nil { //nolint:gosec // G703: %ProgramData% is set by Windows for services
		s.path = filepath.Join(dir, "service.log")
		s.file, _ = os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // G304: a fixed path under ProgramData
	}
	return s
}

func (s *serviceLog) event(level, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.elog != nil {
		switch level {
		case "ERROR":
			_ = s.elog.Error(eventID, line)
		case "WARN":
			_ = s.elog.Warning(eventID, line)
		case "START", "STOP":
			_ = s.elog.Info(eventID, line)
		}
		return // informational lines are not sent to the event log
	}
	if s.file == nil {
		return
	}
	if fi, err := s.file.Stat(); err == nil && fi.Size() > maxServiceLog {
		_ = s.file.Close()
		_ = os.Rename(s.path, s.path+".1")                                         //nolint:gosec // G703: a fixed path under ProgramData
		s.file, _ = os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // G304: a fixed path under ProgramData
		if s.file == nil {
			return
		}
	}
	_, _ = fmt.Fprintln(s.file, strings.TrimSpace(line))
}

func (s *serviceLog) close() {
	if s.elog != nil {
		_ = s.elog.Close()
	}
	if s.file != nil {
		_ = s.file.Close()
	}
}

type handler struct {
	args []string
	out  *serviceLog
	code int
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	w := &lineRouter{emit: h.out.event}
	h.out.event("START", "scanit-collector service starting: "+strings.Join(h.args, " "))
	go func() { done <- cli.Main(ctx, h.args, cli.Env{Stdout: w, Stderr: w}) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	finish := func(code int) (bool, uint32) {
		cancel()
		h.code = code
		level := "STOP"
		if code != 0 {
			level = "ERROR"
		}
		h.out.event(level, fmt.Sprintf("scanit-collector service stopped (exit code %d)", code))
		return false, uint32(code) //nolint:gosec // G115: exit codes are small
	}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				return finish(<-done)
			}
		case code := <-done:
			return finish(code)
		}
	}
}
