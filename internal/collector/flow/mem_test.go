package flow

import (
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// TestMemoryAt100kConversations reports what 100 000 live conversations
// cost. It is a measurement, logged with -v; the assertion is only a
// generous ceiling.
func TestMemoryAt100kConversations(t *testing.T) {
	if testing.Short() {
		t.Skip("measurement")
	}
	const flows = 100_000
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	a := NewAggregator(AggConfig{MaxConversations: 2 * flows})
	now := time.Now()
	for j := 0; j < flows; j++ {
		r := Record{
			Src: netip.AddrFrom4([4]byte{10, byte(1 + j/65536), byte(j / 256), byte(j)}), Dst: netip.AddrFrom4([4]byte{10, 200, byte(j / 7), byte(j%250 + 1)}),
			SrcPort: uint16(32768 + j%20000), DstPort: 502, Proto: 6, Bytes: 1500, Packets: 10,
		}
		a.Add(&r, now)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	live := a.Live()
	heap := after.HeapAlloc - before.HeapAlloc
	t.Logf("%d live conversations: %.1f MiB of heap, %d bytes per conversation", live, float64(heap)/(1<<20), heap/uint64(live))
	if live != flows {
		t.Fatalf("live = %d", live)
	}
	if heap > 64<<20 {
		t.Errorf("heap grew by %d MiB for 100k conversations", heap>>20)
	}
	runtime.KeepAlive(a)
}
