package main

import (
	"encoding/json"
	"net/http/httptest"
	"nodepulse/access-analytics/internal/accessanalytics"
	"path/filepath"
	"testing"
	"time"
)

func TestFilterValidationAndExactClient(t *testing.T) {
	now := time.Now().UnixMilli()
	f, err := parseFilter(httptest.NewRequest("GET", "/snapshot?email=01&source_ip=::ffff:203.0.113.8&hours=24", nil), now)
	if err != nil || f.Email != "01" || f.SourceIP != "203.0.113.8" || f.Until != 0 {
		t.Fatalf("bad filter: %+v %v", f, err)
	}
	for _, q := range []string{"hours=-1", "hours=745", "source_ip=bad", "since=200&until=100", "since=1&until=9999999999999"} {
		if _, err := parseFilter(httptest.NewRequest("GET", "/snapshot?"+q, nil), now); err == nil {
			t.Fatalf("accepted %s", q)
		}
	}
}

func TestHTTPReadOnlySurface(t *testing.T) {
	dir := t.TempDir()
	s, err := accessanalytics.New(filepath.Join(dir, "spool"), filepath.Join(dir, "analytics.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := handler(s, false)
	for _, route := range []string{"/snapshot?hours=24", "/applications?hours=24", "/health"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", route, w.Code)
		}
		var v any
		if json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal("invalid JSON")
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing no-store")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/snapshot", nil))
	if w.Code != 405 {
		t.Fatal("write accepted")
	}
}
