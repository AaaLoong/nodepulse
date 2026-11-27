package accessanalytics

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"
)

type ApplicationSummary struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Up           int64   `json:"up"`
	Down         int64   `json:"down"`
	UpRate       float64 `json:"up_rate"`
	DownRate     float64 `json:"down_rate"`
	Connections  int64   `json:"connections"`
	Targets      int64   `json:"targets"`
	LastSeen     int64   `json:"last_seen"`
	RecentActive bool    `json:"recent_active"`
}
type ApplicationDestination struct {
	Destination
	Rules []ApplicationRule `json:"rules"`
}
type ApplicationDetails struct {
	ID       string                   `json:"id"`
	Name     string                   `json:"name"`
	Page     int                      `json:"page"`
	PageSize int                      `json:"page_size"`
	Total    int                      `json:"total"`
	Items    []ApplicationDestination `json:"items"`
}
type ApplicationsSnapshot struct {
	Applications []ApplicationSummary `json:"applications"`
	Details      *ApplicationDetails  `json:"details,omitempty"`
}

// QueryApplications scans every matched target rather than the original top
// 1000 destinations. Details are paged after matching so all hits are reachable.
func (s *Service) QueryApplications(ctx context.Context, filter Filter, appID string, page, pageSize int) (*ApplicationsSnapshot, error) {
	if filter.Since > 0 && filter.Until > 0 && filter.Since > filter.Until {
		return nil, errors.New("analytics time range is reversed")
	}
	if appID != "" && !appMatcher.known(appID) {
		return nil, errors.New("unknown application")
	}
	if page < 1 || page > 100000 || pageSize < 1 || pageSize > 100 {
		return nil, errors.New("invalid details page")
	}
	where, args := filterSQL(filter, true)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT target,SUM(up),SUM(down),SUM(connections),MAX(CASE WHEN up>0 OR down>0 THEN last_seen ELSE 0 END)
		FROM minute_traffic`+where+` GROUP BY target`, args...)
	if err != nil {
		return nil, err
	}
	summaries := map[string]*ApplicationSummary{}
	for rows.Next() {
		var target string
		var up, down, connections, last int64
		if err = rows.Scan(&target, &up, &down, &connections, &last); err != nil {
			rows.Close()
			return nil, err
		}
		id, _ := appMatcher.match(target)
		entry := summaries[id]
		if entry == nil {
			entry = &ApplicationSummary{ID: id, Name: appMatcher.name(id)}
			summaries[id] = entry
		}
		entry.Up += up
		entry.Down += down
		entry.Connections += connections
		entry.Targets++
		if last > entry.LastSeen {
			entry.LastSeen = last
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	out := &ApplicationsSnapshot{Applications: make([]ApplicationSummary, 0, len(summaries))}
	if appID != "" {
		out.Details = &ApplicationDetails{ID: appID, Name: appMatcher.name(appID), Page: page, PageSize: pageSize, Items: []ApplicationDestination{}}
		rows, err = tx.QueryContext(ctx, `SELECT target,port,network,outbound,SUM(up),SUM(down),SUM(connections),MAX(CASE WHEN up>0 OR down>0 THEN last_seen ELSE 0 END)
			FROM minute_traffic`+where+` GROUP BY target,port,network,outbound ORDER BY SUM(up)+SUM(down) DESC,target,port,network,outbound`, args...)
		if err != nil {
			return nil, err
		}
		offset := (page - 1) * pageSize
		for rows.Next() {
			var d ApplicationDestination
			if err = rows.Scan(&d.Target, &d.Port, &d.Network, &d.Outbound, &d.Up, &d.Down, &d.Connections, &d.LastSeen); err != nil {
				rows.Close()
				return nil, err
			}
			id, rules := appMatcher.match(d.Target)
			if id != appID {
				continue
			}
			out.Details.Total++
			if out.Details.Total > offset && len(out.Details.Items) < pageSize {
				d.Rules = rules
				out.Details.Items = append(out.Details.Items, d)
			}
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		if err = rows.Close(); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	now := time.Now()
	nowMS := now.UnixMilli()
	s.stateMu.Lock()
	s.pruneSamplesLocked(now)
	samples := append([]sample(nil), s.samples...)
	s.stateMu.Unlock()
	appRates := map[string]rateBytes{}
	destRates := map[destinationKey]rateBytes{}
	for _, sm := range samples {
		if !matchesFilter(sm, filter) {
			continue
		}
		id, _ := appMatcher.match(sm.Target)
		rate := appRates[id]
		rate.up += sm.Up
		rate.down += sm.Down
		appRates[id] = rate
		if id == appID {
			key := destinationKey{sm.Target, sm.Port, sm.Network, sm.Outbound}
			r := destRates[key]
			r.up += sm.Up
			r.down += sm.Down
			destRates[key] = r
		}
	}
	for id, entry := range summaries {
		rate := appRates[id]
		entry.UpRate = float64(rate.up) / rateWindow.Seconds()
		entry.DownRate = float64(rate.down) / rateWindow.Seconds()
		entry.RecentActive = isRecentActive(entry.LastSeen, nowMS)
		out.Applications = append(out.Applications, *entry)
	}
	sort.Slice(out.Applications, func(i, j int) bool {
		a, b := out.Applications[i], out.Applications[j]
		if a.Up+a.Down != b.Up+b.Down {
			return a.Up+a.Down > b.Up+b.Down
		}
		return a.Name < b.Name
	})
	if out.Details != nil {
		for i := range out.Details.Items {
			d := &out.Details.Items[i]
			rate := destRates[destinationKey{d.Target, d.Port, d.Network, d.Outbound}]
			d.UpRate = float64(rate.up) / rateWindow.Seconds()
			d.DownRate = float64(rate.down) / rateWindow.Seconds()
		}
	}
	return out, nil
}
