package accessanalytics

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

type destinationKey struct {
	target   string
	port     int
	network  string
	outbound string
}

type rateBytes struct{ up, down int64 }

// Query returns an aggregate over minute buckets, with rates computed only from
// batches received in this process during the last 15 seconds.
func (s *Service) Query(ctx context.Context, filter Filter) (*Snapshot, error) {
	if filter.Since > 0 && filter.Until > 0 && filter.Since > filter.Until {
		return nil, errors.New("analytics time range is reversed")
	}
	now := time.Now()
	where, args := filterSQL(filter, true)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	snapshot := &Snapshot{
		RetentionDays: RetentionDays,
		Sources:       []Source{},
		Destinations:  []Destination{},
		Inbounds:      []string{},
	}
	if err := tx.QueryRowContext(ctx, `SELECT collected_since,updated_at FROM metadata WHERE id=1`).
		Scan(&snapshot.CollectedSince, &snapshot.UpdatedAt); err != nil {
		return nil, err
	}
	// Loss counters follow the selected time range (whole minute buckets).
	lossWhere, lossArgs := filterSQL(Filter{Since: filter.Since, Until: filter.Until}, false)
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(dropped),0),COALESCE(SUM(corrupt),0) FROM minute_loss`+lossWhere, lossArgs...).
		Scan(&snapshot.Dropped, &snapshot.Corrupt); err != nil {
		return nil, err
	}
	if cutoff := minuteBucket(now.Add(-RetentionDays * 24 * time.Hour).UnixMilli()); snapshot.CollectedSince != 0 && snapshot.CollectedSince < cutoff {
		snapshot.CollectedSince = cutoff
	}
	rows, err := tx.QueryContext(ctx, `SELECT source_ip,SUM(up),SUM(down),SUM(connections),
		COUNT(DISTINCT target),MAX(CASE WHEN up>0 OR down>0 THEN last_seen ELSE 0 END) FROM minute_traffic`+where+
		` GROUP BY source_ip ORDER BY SUM(up)+SUM(down) DESC,source_ip`, args...)
	if err != nil {
		return nil, err
	}
	sourceIndex := make(map[string]int)
	for rows.Next() {
		var src Source
		if err := rows.Scan(&src.SourceIP, &src.Up, &src.Down, &src.Connections, &src.Targets, &src.LastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		src.InboundTags, src.Emails = []string{}, []string{}
		sourceIndex[src.SourceIP] = len(snapshot.Sources)
		snapshot.Sources = append(snapshot.Sources, src)
		snapshot.Totals.Up += src.Up
		snapshot.Totals.Down += src.Down
		snapshot.Totals.Connections += src.Connections
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	snapshot.Totals.SourceCount = int64(len(snapshot.Sources))
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT target) FROM minute_traffic`+where, args...).
		Scan(&snapshot.Totals.TargetCount); err != nil {
		return nil, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT DISTINCT source_ip,inbound,email FROM minute_traffic`+where, args...)
	if err != nil {
		return nil, err
	}
	tags := make(map[string]map[string]struct{})
	emails := make(map[string]map[string]struct{})
	for rows.Next() {
		var ip, inbound, email string
		if err := rows.Scan(&ip, &inbound, &email); err != nil {
			rows.Close()
			return nil, err
		}
		addSet(tags, ip, inbound)
		addSet(emails, ip, email)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for ip, index := range sourceIndex {
		snapshot.Sources[index].InboundTags = sortedSet(tags[ip])
		snapshot.Sources[index].Emails = sortedSet(emails[ip])
	}
	rows, err = tx.QueryContext(ctx, `SELECT target,port,network,outbound,SUM(up),SUM(down),
		SUM(connections),MAX(CASE WHEN up>0 OR down>0 THEN last_seen ELSE 0 END) FROM minute_traffic`+where+
		` GROUP BY target,port,network,outbound ORDER BY SUM(up)+SUM(down) DESC,target,port,network,outbound LIMIT 1000`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var dst Destination
		if err := rows.Scan(&dst.Target, &dst.Port, &dst.Network, &dst.Outbound,
			&dst.Up, &dst.Down, &dst.Connections, &dst.LastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		snapshot.Destinations = append(snapshot.Destinations, dst)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Keep the inbound selector usable when an inbound or source is selected.
	allWhere, allArgs := filterSQL(Filter{Since: filter.Since, Until: filter.Until}, false)
	rows, err = tx.QueryContext(ctx, `SELECT DISTINCT inbound FROM minute_traffic`+allWhere+` ORDER BY inbound`, allArgs...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var inbound string
		if err := rows.Scan(&inbound); err != nil {
			rows.Close()
			return nil, err
		}
		if inbound != "" {
			snapshot.Inbounds = append(snapshot.Inbounds, inbound)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	now = time.Now()
	nowMS := now.UnixMilli()
	snapshot.ServerTime = nowMS
	s.stateMu.Lock()
	s.pruneSamplesLocked(now)
	samples := append([]sample(nil), s.samples...)
	lastErr, geo := s.lastErr, s.geo
	s.stateMu.Unlock()
	switch {
	case lastErr != nil:
		snapshot.Status, snapshot.Message = "error", lastErr.Error()
	case snapshot.UpdatedAt == 0:
		snapshot.Status, snapshot.Message = "waiting", "Waiting for collector batches"
	case nowMS-snapshot.UpdatedAt > int64(30*time.Second/time.Millisecond):
		snapshot.Status, snapshot.Message = "stale", "Collector has not reported recently"
	default:
		snapshot.Status, snapshot.Message = "collecting", "Collecting recent traffic"
	}
	sourceRates := make(map[string]rateBytes)
	destinationRates := make(map[destinationKey]rateBytes)
	for _, sm := range samples {
		if !matchesFilter(sm, filter) {
			continue
		}
		rate := sourceRates[sm.SourceIP]
		rate.up += sm.Up
		rate.down += sm.Down
		sourceRates[sm.SourceIP] = rate
		key := destinationKey{sm.Target, sm.Port, sm.Network, sm.Outbound}
		rate = destinationRates[key]
		rate.up += sm.Up
		rate.down += sm.Down
		destinationRates[key] = rate
	}
	seconds := rateWindow.Seconds()
	live, liveErr := s.liveConnections(ctx, filter)
	for i := range snapshot.Sources {
		src := &snapshot.Sources[i]
		if liveErr == nil {
			count := live[src.SourceIP]
			src.ActiveConnections = &count
		}
		src.RecentActive = isRecentActive(src.LastSeen, nowMS)
		src.Location = resolveLocation(src.SourceIP, geo)
		rate := sourceRates[src.SourceIP]
		src.UpRate, src.DownRate = float64(rate.up)/seconds, float64(rate.down)/seconds
		snapshot.Totals.UpRate += src.UpRate
		snapshot.Totals.DownRate += src.DownRate
	}
	for i := range snapshot.Destinations {
		dst := &snapshot.Destinations[i]
		rate := destinationRates[destinationKey{dst.Target, dst.Port, dst.Network, dst.Outbound}]
		dst.UpRate, dst.DownRate = float64(rate.up)/seconds, float64(rate.down)/seconds
	}
	return snapshot, nil
}

func filterSQL(filter Filter, includeDimensions bool) (string, []any) {
	conditions := []string{}
	args := []any{}
	if filter.Since > 0 {
		conditions, args = append(conditions, "bucket>=?"), append(args, minuteBucket(filter.Since))
	}
	if filter.Until > 0 {
		conditions, args = append(conditions, "bucket<=?"), append(args, minuteBucket(filter.Until))
	}
	if includeDimensions {
		if filter.Inbound != "" {
			conditions, args = append(conditions, "inbound=?"), append(args, filter.Inbound)
		}
		if filter.SourceIP != "" {
			conditions, args = append(conditions, "source_ip=?"), append(args, filter.SourceIP)
		}
		if filter.Email != "" {
			conditions, args = append(conditions, "email=?"), append(args, filter.Email)
		}
		if len(filter.Emails) > 0 {
			conditions = append(conditions, "email IN ("+strings.TrimSuffix(strings.Repeat("?,", len(filter.Emails)), ",")+")")
			for _, email := range filter.Emails {
				args = append(args, email)
			}
		}
		if filter.Search != "" {
			needle := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(filter.Search))
			pattern := "%" + needle + "%"
			conditions = append(conditions, `(LOWER(source_ip) LIKE ? ESCAPE '\' OR LOWER(inbound) LIKE ? ESCAPE '\' OR
				LOWER(email) LIKE ? ESCAPE '\' OR LOWER(target) LIKE ? ESCAPE '\' OR CAST(port AS TEXT) LIKE ? ESCAPE '\' OR
				LOWER(network) LIKE ? ESCAPE '\' OR LOWER(outbound) LIKE ? ESCAPE '\')`)
			for range 7 {
				args = append(args, pattern)
			}
		}
	}
	if len(conditions) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conditions, " AND "), args
}

func matchesFilter(sm sample, f Filter) bool {
	if len(f.Emails) > 0 {
		matched := false
		for _, email := range f.Emails {
			if sm.Email == email {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if (f.Since > 0 && sm.timestamp < f.Since) || (f.Until > 0 && sm.timestamp > f.Until) ||
		(f.Inbound != "" && sm.Inbound != f.Inbound) || (f.SourceIP != "" && sm.SourceIP != f.SourceIP) ||
		(f.Email != "" && sm.Email != f.Email) {
		return false
	}
	if f.Search == "" {
		return true
	}
	needle := strings.ToLower(f.Search)
	for _, value := range []string{sm.SourceIP, sm.Inbound, sm.Email, sm.Target, strconv.Itoa(sm.Port), sm.Network, sm.Outbound} {
		if strings.Contains(strings.ToLower(value), needle) {
			return true
		}
	}
	return false
}

func addSet(sets map[string]map[string]struct{}, key, value string) {
	if value == "" {
		return
	}
	if sets[key] == nil {
		sets[key] = make(map[string]struct{})
	}
	sets[key][value] = struct{}{}
}

func sortedSet(set map[string]struct{}) []string {
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func resolveLocation(raw string, geo GeoFunc) string {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return "unknown"
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.IsPrivate() {
		return "private"
	}
	if geo != nil && ip.IsGlobalUnicast() {
		if location := strings.TrimSpace(geo(ip.String())); location != "" {
			return location
		}
	}
	return "unknown"
}

func isRecentActive(lastSeen, nowMS int64) bool {
	return lastSeen > 0 && lastSeen <= nowMS+5000 && nowMS-lastSeen <= int64(30*time.Second/time.Millisecond)
}
