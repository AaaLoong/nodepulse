package accessanalytics

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const (
	minuteMS       = int64(time.Minute / time.Millisecond)
	maxLineBytes   = 16 << 20
	maxIngestLines = 4096
	rateWindow     = 15 * time.Second
	spoolRetention = 48 * time.Hour
)

// Service owns a dedicated SQLite database. Ingest may run independently of
// HTTP requests; only complete collector batches advance its checkpoint.
type Service struct {
	spoolDir string
	db       *sql.DB
	ingestMu sync.Mutex
	stateMu  sync.Mutex
	closed   bool
	lastErr  error
	samples  []sample
	geo      GeoFunc
}

// New opens the spool and the dedicated analytics database. geoPath is reserved
// for the caller's local resolver; attach that resolver with SetGeoResolver.
func New(spoolDir, dbPath, geoPath string) (*Service, error) {
	_ = geoPath
	if spoolDir == "" || dbPath == "" {
		return nil, errors.New("spool directory and database path are required")
	}
	if err := os.MkdirAll(spoolDir, 0700); err != nil {
		return nil, fmt.Errorf("create spool directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		return nil, fmt.Errorf("create analytics database directory: %w", err)
	}
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("create analytics database: %w", err)
	}
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return nil, fmt.Errorf("restrict analytics database: %w", err)
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	setup := []string{
		`PRAGMA busy_timeout=5000`,
		`PRAGMA journal_mode=WAL`,
		`PRAGMA synchronous=NORMAL`,
		`CREATE TABLE IF NOT EXISTS minute_traffic (
			bucket INTEGER NOT NULL, source_ip TEXT NOT NULL, inbound TEXT NOT NULL,
			email TEXT NOT NULL, target TEXT NOT NULL, port INTEGER NOT NULL,
			network TEXT NOT NULL, outbound TEXT NOT NULL, up INTEGER NOT NULL,
			down INTEGER NOT NULL, connections INTEGER NOT NULL, last_seen INTEGER NOT NULL,
			PRIMARY KEY(bucket, source_ip, inbound, email, target, port, network, outbound)
		) WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS traffic_inbound_time ON minute_traffic(inbound, bucket, source_ip)`,
		`CREATE INDEX IF NOT EXISTS traffic_source_time ON minute_traffic(source_ip, bucket)`,
		`CREATE TABLE IF NOT EXISTS checkpoints (name TEXT PRIMARY KEY, offset INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS metadata (
			id INTEGER PRIMARY KEY CHECK(id=1), collected_since INTEGER NOT NULL,
			updated_at INTEGER NOT NULL, dropped INTEGER NOT NULL
		)`,
		`INSERT OR IGNORE INTO metadata(id,collected_since,updated_at,dropped) VALUES(1,0,0,0)`,
		// Per-minute loss counters so warnings follow the selected time range
		// instead of persisting forever once anything was ever dropped.
		`CREATE TABLE IF NOT EXISTS minute_loss (
			bucket INTEGER PRIMARY KEY, dropped INTEGER NOT NULL DEFAULT 0, corrupt INTEGER NOT NULL DEFAULT 0
		)`,
	}
	for _, stmt := range setup {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("initialize analytics database: %w", err)
		}
	}
	return &Service{spoolDir: spoolDir, db: db}, nil
}

// SetGeoResolver installs a local resolver; private and loopback IPs are
// classified without calling it. Passing nil returns public IPs as unknown.
func (s *Service) SetGeoResolver(resolve GeoFunc) {
	s.stateMu.Lock()
	s.geo = resolve
	s.stateMu.Unlock()
}

func (s *Service) Close() error {
	s.ingestMu.Lock()
	defer s.ingestMu.Unlock()
	s.stateMu.Lock()
	if s.closed {
		s.stateMu.Unlock()
		return nil
	}
	s.closed = true
	s.stateMu.Unlock()
	return s.db.Close()
}

// Ingest processes at most 4096 lines per call so a backlog cannot monopolize
// the panel. The checkpoint, aggregates, and dropped count share a transaction.
func (s *Service) Ingest() (err error) {
	s.ingestMu.Lock()
	defer s.ingestMu.Unlock()
	defer func() {
		s.stateMu.Lock()
		s.lastErr = err
		s.stateMu.Unlock()
	}()
	s.stateMu.Lock()
	closed := s.closed
	s.stateMu.Unlock()
	if closed {
		return errors.New("analytics service is closed")
	}
	entries, err := os.ReadDir(s.spoolDir)
	if err != nil {
		return fmt.Errorf("read analytics spool: %w", err)
	}
	now := time.Now()
	remaining := maxIngestLines
	for _, entry := range entries { // ReadDir returns lexical order (UTC hour order).
		if _, ok := spoolHour(entry.Name()); !ok || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			return statErr
		}
		if !info.Mode().IsRegular() {
			continue
		}
		n, readErr := s.ingestFile(entry.Name(), remaining, now)
		if readErr != nil {
			return fmt.Errorf("ingest %s: %w", entry.Name(), readErr)
		}
		remaining -= n
		if remaining == 0 {
			break
		}
	}
	cutoff := now.Add(-RetentionDays * 24 * time.Hour).UnixMilli()
	if _, err := s.db.Exec(`DELETE FROM minute_traffic WHERE bucket < ?`, minuteBucket(cutoff)); err != nil {
		return fmt.Errorf("prune analytics history: %w", err)
	}
	if _, err := s.db.Exec(`DELETE FROM minute_loss WHERE bucket < ?`, minuteBucket(cutoff)); err != nil {
		return fmt.Errorf("prune analytics loss counters: %w", err)
	}
	if err := s.pruneSpool(entries, now); err != nil {
		return fmt.Errorf("prune analytics spool: %w", err)
	}
	return nil
}

func (s *Service) ingestFile(name string, limit int, now time.Time) (int, error) {
	f, err := os.Open(filepath.Join(s.spoolDir, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var offset int64
	err = tx.QueryRow(`SELECT offset FROM checkpoints WHERE name=?`, name).Scan(&offset)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if offset < 0 || offset > info.Size() {
		// The collector only ever rolls back its own incomplete append, which
		// never reaches below a checkpoint (only complete lines are consumed).
		// A file shorter than its checkpoint was therefore replaced: read it
		// from the start instead of halting every later file forever.
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	stmt, err := tx.Prepare(`INSERT INTO minute_traffic
		(bucket,source_ip,inbound,email,target,port,network,outbound,up,down,connections,last_seen)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(bucket,source_ip,inbound,email,target,port,network,outbound)
		DO UPDATE SET up=up+excluded.up, down=down+excluded.down,
		connections=connections+excluded.connections, last_seen=MAX(last_seen,excluded.last_seen)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	lossStmt, err := tx.Prepare(`INSERT INTO minute_loss(bucket,dropped,corrupt) VALUES(?,?,?)
		ON CONFLICT(bucket) DO UPDATE SET dropped=dropped+excluded.dropped, corrupt=corrupt+excluded.corrupt`)
	if err != nil {
		return 0, err
	}
	defer lossStmt.Close()
	reader := bufio.NewReaderSize(f, 64<<10)
	var recent []sample
	count := 0
	corrupt := int64(0)
	lastTS := now.UnixMilli()
	if h, ok := spoolHour(name); ok && h.Before(now.UTC().Truncate(time.Hour)) {
		lastTS = h.UnixMilli()
	}
	for count < limit {
		line, complete, err := readCompleteLine(reader)
		if err != nil {
			return 0, err
		}
		if !complete {
			break
		}
		offset += int64(len(line))
		count++
		var b batch
		if json.Unmarshal(line, &b) != nil || validateBatch(b) != nil {
			// A damaged line (e.g. after a crash) is skipped and counted so a
			// single bad batch cannot stop collection; the page shows the count.
			corrupt++
			continue
		}
		lastTS = b.Timestamp
		for _, r := range b.Records {
			lastSeen := r.LastSeen
			// Legacy batches have only a five-second batch timestamp. Never
			// advance traffic time for connection-only or idle records.
			if r.Up == 0 && r.Down == 0 {
				lastSeen = 0
			} else if lastSeen == 0 {
				lastSeen = b.Timestamp
			}
			if _, err := stmt.Exec(minuteBucket(b.Timestamp), r.SourceIP, r.Inbound, r.Email,
				r.Target, r.Port, r.Network, r.Outbound, r.Up, r.Down, r.Connections, lastSeen); err != nil {
				return 0, err
			}
			if b.Timestamp >= now.Add(-rateWindow).UnixMilli() {
				recent = append(recent, sample{timestamp: b.Timestamp, record: r})
			}
		}
		if b.Dropped > 0 {
			if _, err := lossStmt.Exec(minuteBucket(b.Timestamp), b.Dropped, 0); err != nil {
				return 0, err
			}
		}
		if _, err := tx.Exec(`UPDATE metadata SET
			collected_since=CASE WHEN collected_since=0 OR collected_since>? THEN ? ELSE collected_since END,
			updated_at=MAX(updated_at,?), dropped=dropped+? WHERE id=1`,
			b.Timestamp, b.Timestamp, b.Timestamp, b.Dropped); err != nil {
			return 0, err
		}
	}
	if count == 0 {
		return 0, nil
	}
	if corrupt > 0 {
		if _, err := lossStmt.Exec(minuteBucket(lastTS), 0, corrupt); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO checkpoints(name,offset) VALUES(?,?)
		ON CONFLICT(name) DO UPDATE SET offset=excluded.offset`, name, offset); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.stateMu.Lock()
	s.samples = append(s.samples, recent...)
	s.pruneSamplesLocked(time.Now())
	s.stateMu.Unlock()
	return count, nil
}

func readCompleteLine(r *bufio.Reader) ([]byte, bool, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > maxLineBytes {
			return nil, false, errors.New("spool line exceeds 16 MiB")
		}
		line = append(line, part...)
		switch {
		case err == nil:
			return line, true, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			return nil, false, nil // Leave any incomplete bytes for the next poll.
		default:
			return nil, false, err
		}
	}
}

func validateBatch(b batch) error {
	if b.Timestamp <= 0 || b.Interval <= 0 || b.Dropped < 0 {
		return errors.New("invalid timestamp, interval or dropped count")
	}
	for _, r := range b.Records {
		if _, err := netip.ParseAddr(r.SourceIP); err != nil || strings.TrimSpace(r.Target) == "" ||
			r.Port < 0 || r.Port > 65535 || r.Up < 0 || r.Down < 0 || r.Connections < 0 || r.LastSeen < 0 || r.LastSeen > b.Timestamp {
			return errors.New("invalid source IP, destination, port or counter")
		}
	}
	return nil
}

func minuteBucket(ms int64) int64 { return ms / minuteMS * minuteMS }

func spoolHour(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, "traffic-") || !strings.HasSuffix(name, ".jsonl") || len(name) != len("traffic-2006010215.jsonl") {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006010215", strings.TrimSuffix(strings.TrimPrefix(name, "traffic-"), ".jsonl"), time.UTC)
	return t, err == nil
}

func (s *Service) pruneSamplesLocked(now time.Time) {
	cutoff := now.Add(-rateWindow).UnixMilli()
	upper := now.Add(5 * time.Second).UnixMilli()
	kept := s.samples[:0]
	for _, sm := range s.samples {
		if sm.timestamp >= cutoff && sm.timestamp <= upper {
			kept = append(kept, sm)
		}
	}
	s.samples = kept
}

func (s *Service) pruneSpool(entries []os.DirEntry, now time.Time) error {
	current := "traffic-" + now.UTC().Format("2006010215") + ".jsonl"
	for _, entry := range entries {
		hour, ok := spoolHour(entry.Name())
		if !ok || entry.Name() == current || !hour.Add(time.Hour).Before(now.Add(-spoolRetention)) || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		path := filepath.Join(s.spoolDir, entry.Name())
		before, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !before.Mode().IsRegular() || before.Size() == 0 || !before.ModTime().Before(now.Add(-spoolRetention)) {
			continue
		}
		var offset int64
		err = s.db.QueryRow(`SELECT offset FROM checkpoints WHERE name=?`, entry.Name()).Scan(&offset)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && offset != before.Size()) {
			continue
		}
		if err != nil {
			return err
		}
		after, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := s.db.Exec(`DELETE FROM checkpoints WHERE name=?`, entry.Name()); err != nil {
			return err
		}
	}
	return nil
}
