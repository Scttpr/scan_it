// Package adapter defines the one interface every collection engine sits
// behind, and a small registry.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/policy"
)

// File types understood by the built-in adapters.
const (
	FileNmapXML    = "nmap-xml"
	FileSNMPWalk   = "snmpwalk"
	FileDevicesCSV = "devices-csv"
	FileLinksCSV   = "links-csv"
)

// ErrNotSupported is returned by an adapter asked for something it cannot do
// on this platform or with this input.
var ErrNotSupported = errors.New("not supported")

// Sink receives observations as an adapter produces them. Emit may block to
// apply back-pressure; an error aborts the adapter.
type Sink interface {
	Emit(ctx context.Context, o *scanitv1.Observation) error
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(ctx context.Context, o *scanitv1.Observation) error

// Emit implements Sink.
func (f SinkFunc) Emit(ctx context.Context, o *scanitv1.Observation) error { return f(ctx, o) }

// JobRequest is a job that already passed the safety policy.
type JobRequest struct {
	Job *scanitv1.Job
	// Targets are the validated targets produced by the policy check. An
	// adapter must use these and never the raw strings in the job spec.
	Targets []netip.Prefix
	// Policy carries the rate, timing and privacy limits in force.
	Policy *policy.Effective
	Log    *slog.Logger
}

// FileInput is a file to convert into observations.
type FileInput struct {
	Type string // one of the File* constants
	Name string // for messages only
	R    io.Reader
	// Zone stamps observations that carry no zone of their own.
	Zone string
	// Options are adapter-specific hints (e.g. "target" for an SNMP walk).
	Options map[string]string
	Log     *slog.Logger
}

// Adapter is one collection engine. Each adapter supports live execution
// (Run) and file input (Import).
type Adapter interface {
	Name() string
	JobKinds() []scanitv1.JobKind
	FileTypes() []string
	Run(ctx context.Context, req *JobRequest, sink Sink) error
	Import(ctx context.Context, in *FileInput, sink Sink) error
}

// Registry maps job kinds and file types to adapters.
type Registry struct {
	byKind map[scanitv1.JobKind]Adapter
	byFile map[string]Adapter
}

// NewRegistry registers the given adapters. A later adapter does not replace
// an earlier one for the same kind or file type.
func NewRegistry(adapters ...Adapter) *Registry {
	r := &Registry{byKind: map[scanitv1.JobKind]Adapter{}, byFile: map[string]Adapter{}}
	for _, a := range adapters {
		for _, k := range a.JobKinds() {
			if _, ok := r.byKind[k]; !ok {
				r.byKind[k] = a
			}
		}
		for _, f := range a.FileTypes() {
			if _, ok := r.byFile[f]; !ok {
				r.byFile[f] = a
			}
		}
	}
	return r
}

// ForJob returns the adapter for a job kind.
func (r *Registry) ForJob(kind scanitv1.JobKind) (Adapter, error) {
	if a, ok := r.byKind[kind]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("no adapter for job kind %s: %w", kind, ErrNotSupported)
}

// ForFile returns the adapter for a file type.
func (r *Registry) ForFile(fileType string) (Adapter, error) {
	if a, ok := r.byFile[fileType]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("no adapter for file type %q: %w", fileType, ErrNotSupported)
}

// Logger returns l or a discard logger.
func Logger(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return slog.New(slog.DiscardHandler)
}
