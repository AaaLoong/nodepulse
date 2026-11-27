package accessanalytics

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestHistoricalConnectionOnlyHasNoTrafficTime(t *testing.T) {
	s, _, _ := openTestService(t)
	now := time.Now().UnixMilli()
	_, err := s.db.Exec("INSERT INTO minute_traffic(bucket,source_ip,inbound,email,target,port,network,outbound,up,down,connections,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", minuteBucket(now), "203.0.113.5", "in", "u", "github.com", 443, "tcp", "direct", 0, 0, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	got := snapshot(t, s, Filter{})
	if len(got.Sources) != 1 || got.Sources[0].LastSeen != 0 {
		t.Fatal("historical connection creation treated as traffic")
	}
	apps, err := s.QueryApplications(context.Background(), Filter{}, "", 1, 20)
	if err != nil || len(apps.Applications) != 1 || apps.Applications[0].LastSeen != 0 {
		t.Fatal("historical rule creation treated as traffic")
	}
}

func TestLiveConnectionsAndTrafficTimestamp(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now().Add(-time.Second).UnixMilli()
	r := record{SourceIP: "203.0.113.9", Inbound: "in-a", Email: "user", Target: "github.com", Port: 443, Network: "tcp", Outbound: "direct", Up: 10, Connections: 1, LastSeen: now - 2200}
	path := filepath.Join(spool, spoolName(time.Now()))
	b := batch{Timestamp: now, Interval: 5, Records: []record{r}}
	if err := os.WriteFile(path, batchLine(t, b), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	var count atomic.Int64
	count.Store(1)
	listener, err := net.Listen("unix", filepath.Join(spool, "live.sock"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"complete": true, "records": []any{map[string]any{"source_ip": "203.0.113.9", "inbound": "in-a", "email": "user", "target": "github.com", "port": 443, "network": "tcp", "outbound": "direct", "count": count.Load()}}})
	})}
	go server.Serve(listener)
	defer server.Close()
	got := snapshot(t, s, Filter{})
	if got.Sources[0].ActiveConnections == nil || *got.Sources[0].ActiveConnections != 1 {
		t.Fatal("idle live flow not counted")
	}
	if got.Sources[0].LastSeen != r.LastSeen {
		t.Fatal("used batch timestamp instead of byte timestamp")
	}
	count.Store(0)
	got = snapshot(t, s, Filter{})
	if *got.Sources[0].ActiveConnections != 0 || !got.Sources[0].RecentActive || got.Sources[0].Connections != 1 {
		t.Fatal("recent/cumulative activity confused with current connections")
	}
	filtered, err := s.liveConnections(context.Background(), Filter{Inbound: "other"})
	if err != nil || filtered[r.SourceIP] != 0 {
		t.Fatal("live filter mismatch")
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	r.Up = 0
	r.LastSeen = 0
	b.Timestamp++
	b.Records = []record{r}
	_, err = file.Write(batchLine(t, b))
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	got = snapshot(t, s, Filter{})
	if got.Sources[0].LastSeen != now-2200 {
		t.Fatal("connection-only record advanced last byte time")
	}
	apps, err := s.QueryApplications(context.Background(), Filter{}, "", 1, 20)
	if err != nil || len(apps.Applications) != 1 || apps.Applications[0].LastSeen != now-2200 {
		t.Fatal("application rule time mismatch")
	}
	server.Close()
	if snapshot(t, s, Filter{}).Sources[0].ActiveConnections != nil {
		t.Fatal("unavailable live source was guessed")
	}
}
