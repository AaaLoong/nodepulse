package accessanalytics

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func batchLine(t *testing.T, b batch) []byte {
	t.Helper()
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func spoolName(t time.Time) string { return "traffic-" + t.UTC().Format("2006010215") + ".jsonl" }

func openTestService(t *testing.T) (*Service, string, string) {
	t.Helper()
	root := t.TempDir()
	spool, db := filepath.Join(root, "spool"), filepath.Join(root, "data", "analytics.db")
	s, err := New(spool, db, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, spool, db
}

func snapshot(t *testing.T, s *Service, f Filter) *Snapshot {
	t.Helper()
	result, err := s.Query(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestIngestPartialResumeAttributionAndFilters(t *testing.T) {
	s, spool, db := openTestService(t)
	now := time.Now().Add(-time.Second)
	first := batch{Timestamp: now.UnixMilli(), Interval: 5, Dropped: 2, Records: []record{
		{SourceIP: "203.0.113.1", Inbound: "in-a", Email: "same@example.com", Target: "one.example", Port: 443, Network: "tcp", Outbound: "direct", Up: 120, Down: 300, Connections: 1},
		{SourceIP: "203.0.113.2", Inbound: "in-b", Email: "same@example.com", Target: "two.example", Port: 443, Network: "tcp", Outbound: "proxy", Up: 400, Down: 700, Connections: 2},
	}}
	second := batch{Timestamp: now.Add(500 * time.Millisecond).UnixMilli(), Interval: 5, Dropped: 3, Records: []record{
		{SourceIP: "203.0.113.1", Inbound: "in-a", Email: "same@example.com", Target: "two.example", Port: 443, Network: "tcp", Outbound: "direct", Up: 30, Down: 50, Connections: 1},
	}}
	secondLine := batchLine(t, second)
	cut := len(secondLine) / 2
	path := filepath.Join(spool, spoolName(now))
	contents := append(batchLine(t, first), secondLine[:cut]...)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil { // incomplete final line must not be consumed twice
		t.Fatal(err)
	}
	got := snapshot(t, s, Filter{})
	if got.Totals.Up != 520 || got.Totals.Down != 1000 || got.Dropped != 2 || got.Totals.SourceCount != 2 {
		t.Fatalf("first totals: %+v dropped=%d", got.Totals, got.Dropped)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := New(spool, db, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(secondLine[cut:]); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	got = snapshot(t, s, Filter{})
	if got.Totals.Up != 550 || got.Totals.Down != 1050 || got.Totals.Connections != 4 || got.Dropped != 5 || got.Totals.TargetCount != 2 {
		t.Fatalf("resumed totals: %+v dropped=%d", got.Totals, got.Dropped)
	}
	selected := snapshot(t, s, Filter{Inbound: "in-a", SourceIP: "203.0.113.1"})
	if len(selected.Sources) != 1 || selected.Sources[0].Up != 150 || selected.Sources[0].Down != 350 ||
		selected.Sources[0].Targets != 2 || len(selected.Destinations) != 2 {
		t.Fatalf("selected source/destinations: %+v %+v", selected.Sources, selected.Destinations)
	}
	if selected.Sources[0].UpRate != 2 || selected.Sources[0].DownRate != float64(50)/15 {
		t.Fatalf("reopened process must only rate newly ingested batches: %+v", selected.Sources[0])
	}
	other := snapshot(t, s, Filter{Inbound: "in-b", SourceIP: "203.0.113.2"})
	if len(other.Sources) != 1 || other.Sources[0].Up != 400 || other.Sources[0].Down != 700 || len(other.Destinations) != 1 {
		t.Fatalf("second IP incorrectly attributed: %+v %+v", other.Sources, other.Destinations)
	}
	searched := snapshot(t, s, Filter{Search: "one.example"})
	if searched.Totals.Up != 120 || searched.Totals.SourceCount != 1 || len(searched.Destinations) != 1 {
		t.Fatalf("search must filter contributing records: %+v", searched)
	}
	if got := snapshot(t, s, Filter{Search: "%"}); got.Totals.SourceCount != 0 {
		t.Fatalf("search must treat SQL wildcards literally: %+v", got.Totals)
	}
	if len(selected.Inbounds) != 2 || selected.Inbounds[0] != "in-a" || selected.Inbounds[1] != "in-b" {
		t.Fatalf("inbound selector narrowed itself: %+v", selected.Inbounds)
	}
}

func TestIngestSkipsMalformedLineAndCountsIt(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now()
	path := filepath.Join(spool, spoolName(now))
	good := batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Dropped: 1, Records: []record{{
		SourceIP: "203.0.113.1", Target: "example.com", Up: 42,
	}}})
	later := batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Records: []record{{
		SourceIP: "203.0.113.1", Target: "example.com", Up: 8,
	}}})
	contents := append(append(append([]byte(nil), good...), []byte("not-json\n")...), later...)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatalf("a malformed line must not stop collection: %v", err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	got := snapshot(t, s, Filter{})
	if got.Status != "collecting" || got.Totals.Up != 50 || got.Dropped != 1 || got.Corrupt != 1 {
		t.Fatalf("malformed line not skipped exactly once: %+v", got)
	}
}

func TestLossCountersFollowTimeRange(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now()
	old := now.Add(-3 * time.Hour)
	if err := os.WriteFile(filepath.Join(spool, spoolName(old)), batchLine(t, batch{Timestamp: old.UnixMilli(), Interval: 5, Dropped: 7}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spool, spoolName(now)), batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Dropped: 2}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(t, s, Filter{Since: now.Add(-time.Hour).UnixMilli(), Until: now.UnixMilli()}); got.Dropped != 2 {
		t.Fatalf("last hour should only report recent drops: %d", got.Dropped)
	}
	if got := snapshot(t, s, Filter{Since: now.Add(-24 * time.Hour).UnixMilli(), Until: now.UnixMilli()}); got.Dropped != 9 {
		t.Fatalf("last day should include older drops: %d", got.Dropped)
	}
}

func TestIngestRereadsReplacedSpoolFile(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now()
	path := filepath.Join(spool, spoolName(now))
	long := batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Records: []record{{
		SourceIP: "203.0.113.1", Target: "a-rather-long-target-name.example.com", Up: 100,
	}}})
	if err := os.WriteFile(path, long, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	short := batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Records: []record{{SourceIP: "203.0.113.2", Target: "b.io", Up: 5}}})
	if err := os.WriteFile(path, short, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatalf("a replaced spool file must not halt ingestion: %v", err)
	}
	if got := snapshot(t, s, Filter{}); got.Totals.Up != 105 || got.Status != "collecting" {
		t.Fatalf("replaced file not read from the start: %+v", got)
	}
}

func TestQueryTimeRangeAndRecentActivity(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now().Add(-time.Second)
	old := now.Add(-2 * time.Hour)
	expired := now.Add(-31 * 24 * time.Hour)
	path := filepath.Join(spool, spoolName(now))
	expiredLine := batchLine(t, batch{Timestamp: expired.UnixMilli(), Interval: 5, Records: []record{{
		SourceIP: "203.0.113.3", Inbound: "in-a", Target: "expired.example", Up: 100,
	}}})
	older := batchLine(t, batch{Timestamp: old.UnixMilli(), Interval: 5, Records: []record{{
		SourceIP: "203.0.113.1", Inbound: "in-a", Target: "old.example", Up: 10,
	}}})
	newer := batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Records: []record{{
		SourceIP: "203.0.113.2", Inbound: "in-a", Target: "new.example", Up: 20,
	}}})
	if err := os.WriteFile(path, append(append(expiredLine, older...), newer...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	all := snapshot(t, s, Filter{})
	if all.Totals.Up != 30 || all.CollectedSince < minuteBucket(now.Add(-RetentionDays*24*time.Hour).UnixMilli()) {
		t.Fatalf("expired minute bucket remained queryable: %+v", all)
	}
	cut := now.Add(-time.Hour).UnixMilli()
	recent := snapshot(t, s, Filter{Since: cut})
	if recent.Totals.Up != 20 || len(recent.Sources) != 1 || !recent.Sources[0].RecentActive {
		t.Fatalf("recent time filter: %+v", recent)
	}
	historical := snapshot(t, s, Filter{Until: cut})
	if historical.Totals.Up != 10 || len(historical.Sources) != 1 || historical.Sources[0].RecentActive || historical.Sources[0].UpRate != 0 {
		t.Fatalf("historical time filter: %+v", historical)
	}
}

func TestPruneOnlyFullyCheckpointedOldSpool(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now()
	old := now.Add(-72 * time.Hour)
	good := batchLine(t, batch{Timestamp: old.UnixMilli(), Interval: 5, Records: []record{{
		SourceIP: "203.0.113.1", Target: "example.com", Up: 1,
	}}})
	completePath := filepath.Join(spool, spoolName(old))
	partialPath := filepath.Join(spool, spoolName(old.Add(-time.Hour)))
	currentPath := filepath.Join(spool, spoolName(now))
	for path, body := range map[string][]byte{
		completePath: good,
		partialPath:  append(append([]byte(nil), good...), []byte("{\"timestamp\":")...),
		currentPath:  batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5}),
	} {
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(completePath); !os.IsNotExist(err) {
		t.Fatalf("fully consumed old file still exists: %v", err)
	}
	for _, path := range []string{partialPath, currentPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("partial or current file removed: %s: %v", path, err)
		}
	}
}

func TestLineLimitAndLocationClassification(t *testing.T) {
	if _, _, err := readCompleteLine(bufioReader(strings.Repeat("x", maxLineBytes+1))); err == nil {
		t.Fatal("oversized line accepted")
	}
	geo := func(string) string { return "country" }
	for _, tc := range []struct{ ip, want string }{
		{"127.0.0.1", "loopback"}, {"::1", "loopback"}, {"10.0.0.1", "private"},
		{"fd00::1", "private"}, {"203.0.113.5", "country"}, {"invalid", "unknown"},
	} {
		if got := resolveLocation(tc.ip, geo); got != tc.want {
			t.Errorf("location(%s) = %q, want %q", tc.ip, got, tc.want)
		}
	}
}

func TestConcurrentIngestAndQuery(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now()
	path := filepath.Join(spool, spoolName(now))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	line := batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Records: []record{{
		SourceIP: "203.0.113.1", Target: "example.com", Up: 1, Connections: 1,
	}}})
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		for range 20 {
			if err := s.Ingest(); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range 20 {
			s.SetGeoResolver(func(string) string { return "country" })
			if _, err := s.Query(context.Background(), Filter{}); err != nil {
				errs <- err
				return
			}
		}
	}()
	close(start)
	for range 10 {
		if _, err := file.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	got := snapshot(t, s, Filter{})
	if got.Totals.Up != 10 || got.Totals.Connections != 10 {
		t.Fatalf("concurrent ingest lost or duplicated bytes: %+v", got.Totals)
	}
}

func TestConcurrentServicesDoNotDuplicateCheckpoint(t *testing.T) {
	first, spool, db := openTestService(t)
	second, err := New(spool, db, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	now := time.Now()
	line := batchLine(t, batch{Timestamp: now.UnixMilli(), Interval: 5, Dropped: 2, Records: []record{{
		SourceIP: "203.0.113.1", Target: "example.com", Up: 7, Connections: 1,
	}}})
	if err := os.WriteFile(filepath.Join(spool, spoolName(now)), line, 0600); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, service := range []*Service{first, second} {
		wg.Add(1)
		go func(s *Service) {
			defer wg.Done()
			<-start
			_ = s.Ingest() // SQLite may reject one concurrent writer; the next poll retries it.
		}(service)
	}
	close(start)
	wg.Wait()
	if err := first.Ingest(); err != nil {
		t.Fatal(err)
	}
	if err := second.Ingest(); err != nil {
		t.Fatal(err)
	}
	got := snapshot(t, first, Filter{})
	if got.Totals.Up != 7 || got.Totals.Connections != 1 || got.Dropped != 2 {
		t.Fatalf("concurrent readers duplicated a batch: %+v", got)
	}
}

func bufioReader(value string) *bufio.Reader { return bufio.NewReader(bytes.NewBufferString(value)) }
