package sensor

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestGenerateZeekLogs runs a real Zeek on a capture with the generated
// policy, to produce the recorded logs in testdata/ (see testdata/README.md):
//
//	SCANIT_GEN_PCAP=<capture> SCANIT_GEN_OUT=<new empty dir> [SCANIT_GEN_DOMAINS=1] [SCANIT_GEN_MACS=1] \
//	SCANIT_ZEEK=/path/to/zeek go test -run TestGenerateZeekLogs ./internal/collector/sensor/
func TestGenerateZeekLogs(t *testing.T) {
	pcap, out := os.Getenv("SCANIT_GEN_PCAP"), os.Getenv("SCANIT_GEN_OUT")
	if pcap == "" || out == "" {
		t.Skip("set SCANIT_GEN_PCAP and SCANIT_GEN_OUT to generate Zeek logs")
	}
	bin, err := ResolveBinary(os.Getenv("SCANIT_ZEEK"))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Binary: bin}
	o := PolicyOptions{Domains: os.Getenv("SCANIT_GEN_DOMAINS") != "", MACs: os.Getenv("SCANIT_GEN_MACS") != ""}
	if err := e.RunCapture(context.Background(), pcap, out, o, time.Minute); err != nil {
		t.Fatal(err)
	}
}
