package sensor

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// TestSensorThroughput measures the log reader and the mapper on a large
// generated conn.log: SCANIT_SENSOR_PERF=<lines> [SCANIT_SENSOR_CONVS=<distinct
// conversations per minute>] go test -run TestSensorThroughput -v ./internal/collector/sensor/
func TestSensorThroughput(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("SCANIT_SENSOR_PERF"))
	if n <= 0 {
		t.Skip("set SCANIT_SENSOR_PERF to the number of conn.log lines")
	}
	distinct, _ := strconv.Atoi(os.Getenv("SCANIT_SENSOR_CONVS"))
	if distinct <= 0 {
		distinct = 100000
	}
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "conn.log"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	start := int64(1793606400)
	services := []string{"modbus", "ssl", "dns", "http", "-", "s7comm", "dnp3"}
	// Lines spread over ten minutes of traffic, in time order.
	for i := 0; i < n; i++ {
		c := i % distinct
		ts := float64(start) + float64(i)*600/float64(n)
		fmt.Fprintf(w, `{"ts":%.6f,"uid":"C%d","id.orig_h":"10.%d.%d.%d","id.orig_p":%d,"id.resp_h":"10.200.%d.%d","id.resp_p":%d,"proto":"tcp","service":"%s","duration":0.5,"orig_bytes":100,"resp_bytes":200,"conn_state":"SF","missed_bytes":0,"history":"ShADadFf","orig_pkts":5,"orig_ip_bytes":360,"resp_pkts":4,"resp_ip_bytes":420,"ip_proto":6}`+"\n",
			ts, i, c>>16&0xff, c>>8&0xff, c&0xff, 1024+c%60000, c%7, c%250, 1+c%1000, services[c%len(services)])
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	st, _ := f.Stat()
	_ = f.Close()

	var peak uint64
	stop := make(chan struct{})
	go func() {
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				runtime.ReadMemStats(&ms)
				peak = max(peak, ms.HeapInuse)
			}
		}
	}()
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var emitted int
	sink := countSink(func() { emitted++ })
	t0 := time.Now()
	is, err := ImportDir(context.Background(), dir, ImportOptions{Mapper: Config{Now: func() time.Time { return time.Unix(start+3600, 0) }}}, sink)
	el := time.Since(t0)
	close(stop)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("conn.log: %d lines, %.1f MiB, %d distinct conversations per cycle", n, float64(st.Size())/(1<<20), distinct)
	t.Logf("import: %s, %.0f lines/s, %.1f MiB/s; %d observations; overflow folded %d", el.Round(time.Millisecond),
		float64(n)/el.Seconds(), float64(st.Size())/(1<<20)/el.Seconds(), emitted, is.Mapper.Agg.OverflowConversations)
	t.Logf("heap in use: base %.1f MiB, peak %.1f MiB", float64(base.HeapInuse)/(1<<20), float64(peak)/(1<<20))

	// Live steady state: the same lines through the tailer, the clock
	// following the records, a flush every five seconds as RunLive does.
	runtime.GC()
	peak = 0
	stop = make(chan struct{})
	go func() {
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				runtime.ReadMemStats(&ms)
				peak = max(peak, ms.HeapInuse)
			}
		}
	}()
	clock := time.Unix(start, 0)
	m := NewMapper(Config{RecordTimeSkew: 2 * time.Minute, Now: func() time.Time { return clock }})
	tl := &Tailer{Dir: dir}
	lastFlush := clock
	emitted = 0
	t0 = time.Now()
	err = tl.Poll(func(kind string, line []byte) {
		m.Line(kind, line)
		// Advance the clock with the records (lines are in time order).
		if i := indexTS(line); i > 0 {
			clock = time.Unix(start+int64(i), 0)
		}
		if clock.Sub(lastFlush) >= 5*time.Second {
			lastFlush = clock
			_ = m.Flush(context.Background(), false, sink)
		}
	})
	_ = m.Flush(context.Background(), true, sink)
	el = time.Since(t0)
	close(stop)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("live path (tailer + mapper, 5 s flushes): %s, %.0f lines/s; %d observations; heap peak %.1f MiB",
		el.Round(time.Millisecond), float64(n)/el.Seconds(), emitted, float64(peak)/(1<<20))
}

// indexTS returns the seconds since the generated start of a line's ts.
func indexTS(line []byte) int64 {
	// {"ts":1793606400.123456,...
	if len(line) < 16 {
		return 0
	}
	v, err := strconv.ParseInt(string(line[6:16]), 10, 64)
	if err != nil {
		return 0
	}
	return v - 1793606400
}

type countSink func()

func (c countSink) Emit(context.Context, *scanitv1.Observation) error {
	c()
	return nil
}
