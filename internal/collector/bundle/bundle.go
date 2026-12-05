// Package bundle reads and writes offline bundles: a file of observations
// produced on a site with no route to the server and pushed later from a
// connected machine.
//
// # File format (version 1)
//
//	bytes 0..7    magic "SCANITB" followed by the format version byte 0x01
//	bytes 8..N    one gzip stream holding length-delimited records; each
//	              record is an unsigned varint length followed by that many
//	              bytes:
//	                record 0      the header, a JSON object (see Header)
//	                record 1..n   one scanit.v1.Observation each, protobuf
//	last 32 bytes SHA-256 of everything before them (magic and gzip stream)
//
// The trailer detects truncation and accidental corruption. It is not a
// signature: a bundle is only as trustworthy as the way it was carried.
package bundle

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

const (
	magic           = "SCANITB\x01"
	trailerLen      = sha256.Size
	maxHeaderBytes  = 64 << 10
	maxRecordBytes  = 16 << 20
	maxDecompressed = 16 << 30
	// FormatName is the value of Header.Format.
	FormatName = "scanit-bundle"
)

// Header is the first record of a bundle. It describes where the
// observations came from so that a bundle is understandable on its own.
type Header struct {
	Format        string    `json:"format"`  // always "scanit-bundle"
	Version       int       `json:"version"` // 1
	CreatedAt     time.Time `json:"created_at"`
	ToolVersion   string    `json:"tool_version,omitempty"`
	CollectorID   string    `json:"collector_id,omitempty"`
	CollectorName string    `json:"collector_name,omitempty"`
	Site          string    `json:"site,omitempty"`
	// Zone is the zone the observations belong to when they carry none.
	Zone string `json:"zone,omitempty"`
	// Sources lists what was collected, for the reader's information.
	Sources []string `json:"sources,omitempty"`
}

// Writer writes one bundle.
type Writer struct {
	dst   io.Writer
	h     hash.Hash
	gz    *gzip.Writer
	count uint64
	buf   []byte
	done  bool
}

// NewWriter starts a bundle on w.
func NewWriter(w io.Writer, hdr Header) (*Writer, error) {
	hdr.Format, hdr.Version = FormatName, 1
	if hdr.CreatedAt.IsZero() {
		hdr.CreatedAt = time.Now().UTC()
	}
	h := sha256.New()
	dst := io.MultiWriter(w, h)
	if _, err := dst.Write([]byte(magic)); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	gz, err := gzip.NewWriterLevel(dst, gzip.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	bw := &Writer{dst: w, h: h, gz: gz}
	raw, err := json.Marshal(hdr)
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if len(raw) > maxHeaderBytes {
		return nil, errors.New("bundle: header too large")
	}
	if err := bw.record(raw); err != nil {
		return nil, err
	}
	return bw, nil
}

func (w *Writer) record(raw []byte) error {
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(raw)))
	if _, err := w.gz.Write(lenBuf[:n]); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	if _, err := w.gz.Write(raw); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	return nil
}

// Write appends one observation.
func (w *Writer) Write(o *scanitv1.Observation) error {
	if w.done {
		return errors.New("bundle: write after close")
	}
	var err error
	w.buf, err = proto.MarshalOptions{}.MarshalAppend(w.buf[:0], o)
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	if len(w.buf) == 0 {
		return nil // an empty observation carries nothing
	}
	if len(w.buf) > maxRecordBytes {
		return errors.New("bundle: observation too large")
	}
	if err := w.record(w.buf); err != nil {
		return err
	}
	w.count++
	return nil
}

// Count is the number of observations written so far.
func (w *Writer) Count() uint64 { return w.count }

// Close finishes the gzip stream and writes the SHA-256 trailer. It does not
// close the underlying writer.
func (w *Writer) Close() error {
	if w.done {
		return nil
	}
	w.done = true
	if err := w.gz.Close(); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	if _, err := w.dst.Write(w.h.Sum(nil)); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	return nil
}

// FileWriter writes a bundle to a file atomically: the data goes to a
// temporary file that is renamed into place on Close.
type FileWriter struct {
	*Writer
	f     *os.File
	final string
}

// Create starts a bundle file at path (mode 0600).
func Create(path string, hdr Header) (*FileWriter, error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".scanit-bundle-*")
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if err := f.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("bundle: %w", err)
	}
	w, err := NewWriter(f, hdr)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	return &FileWriter{Writer: w, f: f, final: path}, nil
}

// Close completes the bundle and moves it into place.
func (fw *FileWriter) Close() error {
	err := fw.Writer.Close()
	if err == nil {
		err = fw.f.Sync()
	}
	if cerr := fw.f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(fw.f.Name())
		return fmt.Errorf("bundle: %w", err)
	}
	if err := os.Rename(fw.f.Name(), fw.final); err != nil {
		_ = os.Remove(fw.f.Name())
		return fmt.Errorf("bundle: %w", err)
	}
	return nil
}

// Abort discards a bundle that will not be completed.
func (fw *FileWriter) Abort() {
	_ = fw.f.Close()
	_ = os.Remove(fw.f.Name())
}

// Reader reads one bundle whose checksum has already been verified.
type Reader struct {
	Header Header
	// Digest is the hex SHA-256 from the trailer; it names the bundle.
	Digest string

	gz  *gzip.Reader
	br  *bufio.Reader
	buf []byte
}

// ErrCorrupt is returned when a bundle is truncated, damaged or not a bundle.
var ErrCorrupt = errors.New("bundle: corrupt or truncated file")

// NewReader verifies the trailer of the bundle held in ra (size bytes long)
// and then opens it. The whole file is hashed before a single record is
// parsed.
func NewReader(ra io.ReaderAt, size int64) (*Reader, error) {
	if size < int64(len(magic))+trailerLen {
		return nil, fmt.Errorf("%w: too short", ErrCorrupt)
	}
	head := make([]byte, len(magic))
	if _, err := ra.ReadAt(head, 0); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if string(head[:len(magic)-1]) != magic[:len(magic)-1] {
		return nil, fmt.Errorf("%w: not a scanit bundle", ErrCorrupt)
	}
	if head[len(magic)-1] != magic[len(magic)-1] {
		return nil, fmt.Errorf("bundle: unsupported format version %d", head[len(magic)-1])
	}
	bodyLen := size - trailerLen
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(ra, 0, bodyLen)); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	want := make([]byte, trailerLen)
	if _, err := ra.ReadAt(want, bodyLen); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	sum := h.Sum(nil)
	if !equal(sum, want) {
		return nil, fmt.Errorf("%w: SHA-256 mismatch", ErrCorrupt)
	}

	gz, err := gzip.NewReader(io.NewSectionReader(ra, int64(len(magic)), bodyLen-int64(len(magic))))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	gz.Multistream(false)
	r := &Reader{gz: gz, Digest: hex.EncodeToString(sum)}
	r.br = bufio.NewReaderSize(io.LimitReader(gz, maxDecompressed), 64<<10)
	raw, err := r.record(maxHeaderBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrCorrupt, err)
	}
	if err := json.Unmarshal(raw, &r.Header); err != nil {
		return nil, fmt.Errorf("%w: header is not JSON", ErrCorrupt)
	}
	if r.Header.Format != FormatName || r.Header.Version != 1 {
		return nil, fmt.Errorf("bundle: unsupported header (format %q, version %d)", clip(r.Header.Format), r.Header.Version)
	}
	return r, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40]
	}
	return s
}

func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

func (r *Reader) record(limit uint64) ([]byte, error) {
	n, err := binary.ReadUvarint(r.br)
	if err != nil {
		return nil, err // io.EOF at a record boundary is the normal end
	}
	if n > limit {
		return nil, fmt.Errorf("record of %d bytes exceeds the limit", n)
	}
	if uint64(cap(r.buf)) < n {
		r.buf = make([]byte, n)
	}
	r.buf = r.buf[:n]
	if _, err := io.ReadFull(r.br, r.buf); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return r.buf, nil
}

// Next returns the next observation, or io.EOF after the last one.
func (r *Reader) Next() (*scanitv1.Observation, error) {
	raw, err := r.record(maxRecordBytes)
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	o := &scanitv1.Observation{}
	if err := proto.Unmarshal(raw, o); err != nil {
		return nil, fmt.Errorf("%w: record is not an observation", ErrCorrupt)
	}
	return o, nil
}

// Close releases the reader.
func (r *Reader) Close() error { return r.gz.Close() }

// File is an open bundle file.
type File struct {
	*Reader
	f *os.File
}

// Open opens and verifies a bundle file.
func Open(path string) (*File, error) {
	f, err := os.Open(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("bundle: %w", err)
	}
	r, err := NewReader(f, st.Size())
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &File{Reader: r, f: f}, nil
}

// Close closes the file.
func (f *File) Close() error {
	_ = f.Reader.Close()
	return f.f.Close()
}
