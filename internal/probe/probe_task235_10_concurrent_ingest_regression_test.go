package probe

import (
	"path/filepath"
	"sync"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestConcurrentIdenticalCapturesRemainIdempotent(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "concurrent.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	baseRecords := []string{"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5", "example.com. 60 IN DNSKEY 257 3 8 key"}
	const callers = 20
	ids := make(chan int64, callers)
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			records := append([]string(nil), baseRecords...)
			if i%2 == 1 { records[0], records[1] = records[1], records[0] }
			c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "concurrent", Source: "probe", QueryLine: "nx.example.com. IN A", Records: records})
			if err != nil { errs <- err; return }
			ids <- c.ID
		}()
	}
	close(start)
	wg.Wait()
	close(ids); close(errs)
	for err := range errs { t.Fatalf("concurrent ingest failed: %v", err) }
	seen := map[int64]bool{}
	for id := range ids { seen[id] = true }
	if len(seen) != 1 { t.Fatalf("identical concurrent captures created %d ids: %v", len(seen), seen) }
	caps, err := svc.ListCaptures()
	if err != nil || len(caps) != 1 { t.Fatalf("captures=%d err=%v", len(caps), err) }
}
