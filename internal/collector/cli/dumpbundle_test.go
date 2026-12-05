package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"scanit.local/scanit/internal/collector/bundle"
)

// TestDumpBundle prints a bundle's observations as JSON lines (a helper for
// checking bundles produced elsewhere, e.g. by the Windows build under Wine):
//
//	SCANIT_DUMP_BUNDLE=<file> go test -run TestDumpBundle -v ./internal/collector/cli/
func TestDumpBundle(t *testing.T) {
	path := os.Getenv("SCANIT_DUMP_BUNDLE")
	if path == "" {
		t.Skip("set SCANIT_DUMP_BUNDLE")
	}
	bf, err := bundle.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bf.Close() }()
	fmt.Printf("header: %+v\n", bf.Header)
	for {
		o, err := bf.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println(protojson.Format(o))
	}
}
