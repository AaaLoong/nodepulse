package accessanalytics

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"
)

// Fetch the collector's live link map at query time. Failure remains unknown
// (JSON null); cumulative counts and recent bytes are never used as a fallback.
func (s *Service) liveConnections(ctx context.Context, f Filter) (map[string]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(s.spoolDir, "live.sock"))
	}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://collector/connections", nil)
	if err != nil {
		return nil, err
	}
	res, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var payload struct {
		Complete bool `json:"complete"`
		Records  []struct {
			record
			Count int64 `json:"count"`
		} `json:"records"`
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("live collector returned %d", res.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	if !payload.Complete {
		return nil, fmt.Errorf("live collector capacity exceeded")
	}
	// Connection state is current, independently of the selected history range.
	f.Since, f.Until = 0, 0
	counts := map[string]int64{}
	for _, r := range payload.Records {
		if r.Count < 0 {
			return nil, fmt.Errorf("negative live count")
		}
		if matchesFilter(sample{record: r.record}, f) {
			counts[r.SourceIP] += r.Count
		}
	}
	return counts, nil
}
