package accessanalytics

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClientAliasesRemainExactAcrossInboundIdentities(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now().Add(-time.Second)
	b := batch{Timestamp: now.UnixMilli(), Interval: 5, Records: []record{
		{SourceIP: "203.0.113.1", Inbound: "in-a", Email: "cli_1@ib1", Target: "chatgpt.com", Port: 443, Network: "tcp", Outbound: "direct", Up: 100, Down: 200, Connections: 1},
		{SourceIP: "203.0.113.1", Inbound: "in-b", Email: "cli_1@ib2", Target: "chatgpt.com", Port: 443, Network: "tcp", Outbound: "direct", Up: 300, Down: 400, Connections: 1},
		{SourceIP: "203.0.113.1", Inbound: "in-a", Email: "cli_11@ib1", Target: "chatgpt.com", Port: 443, Network: "tcp", Outbound: "direct", Up: 9000, Down: 9000, Connections: 1},
	}}
	if err := os.WriteFile(filepath.Join(spool, spoolName(now)), batchLine(t, b), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	f := Filter{Emails: []string{"cli_1@ib1", "cli_1@ib2"}}
	result, err := s.Query(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if result.Totals.Up != 400 || result.Totals.Down != 600 {
		t.Fatalf("wrong alias totals: %+v", result.Totals)
	}
	apps, err := s.QueryApplications(context.Background(), f, "", 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	var up int64
	for _, app := range apps.Applications {
		up += app.Up
	}
	if up != 400 {
		t.Fatalf("wrong app totals: %d", up)
	}
}

func TestClientFilterDoesNotIncludeSimilarNamesOrTargetMatches(t *testing.T) {
	s, spool, _ := openTestService(t)
	now := time.Now().Add(-time.Second)
	b := batch{Timestamp: now.UnixMilli(), Interval: 5, Records: []record{
		{SourceIP: "203.0.113.1", Inbound: "in-a", Email: "01", Target: "chatgpt.com", Port: 443, Network: "tcp", Outbound: "direct", Up: 150, Down: 300, Connections: 1},
		{SourceIP: "203.0.113.1", Inbound: "in-a", Email: "hy2-01", Target: "chatgpt.com", Port: 443, Network: "tcp", Outbound: "direct", Up: 1500, Down: 3000, Connections: 2},
		{SourceIP: "203.0.113.2", Inbound: "in-b", Email: "other", Target: "01.example", Port: 443, Network: "tcp", Outbound: "direct", Up: 15000, Down: 30000, Connections: 3},
	}}
	if err := os.WriteFile(filepath.Join(spool, spoolName(now)), batchLine(t, b), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(); err != nil {
		t.Fatal(err)
	}
	f := Filter{Email: "01"}
	got := snapshot(t, s, f)
	if got.Totals.Up != 150 || got.Totals.Down != 300 || got.Totals.Connections != 1 || got.Totals.SourceCount != 1 || got.Totals.UpRate != 10 || got.Totals.DownRate != 20 {
		t.Fatalf("client filter mixed other clients: %+v", got.Totals)
	}
	apps, err := s.QueryApplications(context.Background(), f, "openai", 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps.Applications) != 1 || apps.Applications[0].Up != 150 || apps.Applications[0].UpRate != 10 || apps.Details.Total != 1 || apps.Details.Items[0].Down != 300 || apps.Details.Items[0].DownRate != 20 {
		t.Fatalf("application scope differs from client scope: %+v, details: %+v", apps.Applications, apps.Details)
	}
	f.Search = "does-not-match"
	if got := snapshot(t, s, f); got.Totals.Up != 0 || got.Totals.UpRate != 0 {
		t.Fatalf("keyword must intersect client filter: %+v", got.Totals)
	}
}
