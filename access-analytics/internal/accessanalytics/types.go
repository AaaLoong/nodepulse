// Package accessanalytics persists the Xray collector's per-flow traffic batches.
package accessanalytics

import "context"

const RetentionDays = 30

// Filter times are Unix milliseconds. Time ranges include whole minute buckets.
type Filter struct {
	Inbound  string
	SourceIP string
	Email    string
	Emails   []string
	Search   string
	Since    int64
	Until    int64
}

type Source struct {
	ActiveConnections *int64   `json:"active_connections"`
	SourceIP          string   `json:"source_ip"`
	Location          string   `json:"location"`
	InboundTags       []string `json:"inbound_tags"`
	Emails            []string `json:"emails"`
	Up                int64    `json:"up"`
	Down              int64    `json:"down"`
	UpRate            float64  `json:"up_rate"`
	DownRate          float64  `json:"down_rate"`
	Connections       int64    `json:"connections"`
	Targets           int64    `json:"targets"`
	LastSeen          int64    `json:"last_seen"`
	RecentActive      bool     `json:"recent_active"`
}

type Destination struct {
	Target      string  `json:"target"`
	Port        int     `json:"port"`
	Network     string  `json:"network"`
	Outbound    string  `json:"outbound"`
	Up          int64   `json:"up"`
	Down        int64   `json:"down"`
	UpRate      float64 `json:"up_rate"`
	DownRate    float64 `json:"down_rate"`
	Connections int64   `json:"connections"`
	LastSeen    int64   `json:"last_seen"`
}

type Totals struct {
	Up          int64   `json:"up"`
	Down        int64   `json:"down"`
	UpRate      float64 `json:"up_rate"`
	DownRate    float64 `json:"down_rate"`
	Connections int64   `json:"connections"`
	SourceCount int64   `json:"source_count"`
	TargetCount int64   `json:"target_count"`
}

type Snapshot struct {
	Status         string        `json:"status"`
	Message        string        `json:"message"`
	ServerTime     int64         `json:"server_time"`
	CollectedSince int64         `json:"collected_since"`
	UpdatedAt      int64         `json:"updated_at"`
	RetentionDays  int           `json:"retention_days"`
	Dropped        int64         `json:"dropped"`
	Corrupt        int64         `json:"corrupt"`
	Sources        []Source      `json:"sources"`
	Destinations   []Destination `json:"destinations"`
	Totals         Totals        `json:"totals"`
	Inbounds       []string      `json:"inbounds"`
}

// GeoFunc resolves a public IP to a coarse location. It must not perform
// unbounded work: Query calls it once per returned source. Empty means unknown.
type GeoFunc func(string) string

// Querier is the interface needed by an HTTP controller.
type Querier interface {
	Query(context.Context, Filter) (*Snapshot, error)
}

type batch struct {
	Timestamp int64    `json:"timestamp"`
	Interval  int      `json:"interval"`
	Dropped   int64    `json:"dropped"`
	Records   []record `json:"records"`
}

type record struct {
	LastSeen    int64  `json:"last_seen,omitempty"`
	SourceIP    string `json:"source_ip"`
	Inbound     string `json:"inbound"`
	Email       string `json:"email"`
	Target      string `json:"target"`
	Port        int    `json:"port"`
	Network     string `json:"network"`
	Outbound    string `json:"outbound"`
	Up          int64  `json:"up"`
	Down        int64  `json:"down"`
	Connections int64  `json:"connections"`
}

type sample struct {
	timestamp int64
	record
}
