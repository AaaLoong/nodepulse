package accessanalytics

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestApplicationMatchingSpecificRulesAndUnknown(t *testing.T) {
	for _, test := range []struct{ target, want string }{
		{"rr1---sn-ojvgq5-c9.googlevideo.com", "youtube"},
		{"yt3.ggpht.com", "youtube"},
		{"unrelated.ggpht.com", "google"},
		{"api.openai.com", "openai"},
		{"codex-cloud-backend.chatgpt.com", "openai"},
		{"aaa.ddd.oaifree.com", "oaifree"},
		{"guc3-spclient.spotify.com", "spotify"},
		{"dl-a10b-1532.mypikpak.com", "pikpak"},
		{"www.python.org", "python"},
		{"js.stripe.com", "stripe"},
		{"o33249.ingest.us.sentry.io", "sentry"},
		{"www.googletagmanager.com", "googleanalytics"},
		{"status.example.com", "komari"},
		{"91.108.56.150", "telegram"},
		{"[2001:b28:f23d::1]", "telegram"},
		{"google.com.attacker.example", "other"},
		{"104.21.16.56", "other"},
	} {
		id, hits := appMatcher.match(test.target)
		if id != test.want {
			t.Errorf("%s => %s; want %s", test.target, id, test.want)
		}
		if (id == "other") != (len(hits) == 0) {
			t.Errorf("%s returned invalid matched rules: %+v", test.target, hits)
		}
	}
}

func TestApplicationSummaryAndUnboundedPagedDetails(t *testing.T) {
	s, _, _ := openTestService(t)
	now := time.Now().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO minute_traffic(bucket,source_ip,inbound,email,target,port,network,outbound,up,down,connections,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1101; i++ {
		_, err = stmt.Exec(minuteBucket(now), "203.0.113.1", "in-a", "same", fmt.Sprintf("host-%04d.unknown.example", i), 443, "tcp", "direct", 1, 2, 1, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"api.openai.com", "chatgpt.com"} {
		_, err = stmt.Exec(minuteBucket(now), "203.0.113.2", "in-b", "same", target, 443, "tcp", "direct", 10, 20, 1, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	stmt.Close()
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	f := Filter{Since: now - 60000, Until: now + 1}
	got, err := s.QueryApplications(context.Background(), f, "other", 56, 20)
	if err != nil {
		t.Fatal(err)
	}
	if got.Details.Total != 1101 || len(got.Details.Items) != 1 || len(got.Details.Items[0].Rules) != 0 {
		t.Fatalf("last page or unknown rules missing: %+v", got.Details)
	}
	summary := map[string]ApplicationSummary{}
	for _, app := range got.Applications {
		summary[app.ID] = app
	}
	if summary["other"].Targets != 1101 || summary["other"].Down != 2202 || summary["openai"].Targets != 2 || summary["openai"].Down != 40 {
		t.Fatalf("bad summaries: %+v", summary)
	}
	selected, err := s.QueryApplications(context.Background(), Filter{SourceIP: "203.0.113.2", Since: f.Since, Until: f.Until}, "openai", 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected.Applications) != 1 || len(selected.Details.Items) != 2 || selected.Details.Total != 2 {
		t.Fatalf("IP filter failed: %+v", selected)
	}
	for _, detail := range selected.Details.Items {
		if len(detail.Rules) == 0 || !strings.Contains(detail.Rules[0].Pattern, "openai") && !strings.Contains(detail.Rules[0].Pattern, "chatgpt") {
			t.Fatalf("missing hit rule: %+v", detail)
		}
	}
	if _, err := s.QueryApplications(context.Background(), f, "invalid-app", 1, 20); err == nil {
		t.Fatal("unknown application accepted")
	}
}
