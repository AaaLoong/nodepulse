package dispatcher

// Optional per-source accounting for the local 3x-ui analytics collector.
// Nothing is enabled unless XRAY_ACCESS_STATS_DIR is explicitly configured.
import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
)

const accessMaxKeys = 16384

type accessKey struct {
	SourceIP string `json:"source_ip"`
	Inbound  string `json:"inbound"`
	Email    string `json:"email"`
	Target   string `json:"target"`
	Port     int    `json:"port"`
	Network  string `json:"network"`
	Outbound string `json:"outbound"`
}

type accessRecord struct {
	accessKey
	Up          int64 `json:"up"`
	Down        int64 `json:"down"`
	Connections int64 `json:"connections"`
	LastSeen    int64 `json:"last_seen,omitempty"`
}

type accessBatch struct {
	Timestamp int64           `json:"timestamp"`
	Interval  int             `json:"interval"`
	Dropped   int64           `json:"dropped"`
	Records   []*accessRecord `json:"records"`
}

type accessCollector struct {
	mu        sync.Mutex
	flushMu   sync.Mutex
	dir       string
	records   map[accessKey]*accessRecord
	dropped   int64
	pending   []byte // Preserve an unwritten batch for the next flush.
	stop      chan struct{}
	done      chan struct{}
	once      sync.Once
	live      map[accessKey]int64
	untracked int64
	server    *http.Server
}

func accessStatsDirectory() string { return strings.TrimSpace(os.Getenv("XRAY_ACCESS_STATS_DIR")) }

func newAccessCollector(dir string) (*accessCollector, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("access analytics spool: %w", err)
	}
	return &accessCollector{dir: dir, records: make(map[accessKey]*accessRecord), live: make(map[accessKey]int64), stop: make(chan struct{}), done: make(chan struct{})}, nil
}

func (c *accessCollector) start() {
	// This is a current lifecycle snapshot, never a traffic/rate heuristic.
	path := filepath.Join(c.dir, "live.sock")
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	listener, err := stdnet.Listen("unix", path)
	if err != nil {
		errors.LogWarning(context.Background(), "access live socket unavailable: ", err)
	} else {
		_ = os.Chmod(path, 0600)
		c.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/connections" {
				http.NotFound(w, r)
				return
			}
			type liveRecord struct {
				accessKey
				Count int64 `json:"count"`
			}
			c.mu.Lock()
			records := make([]liveRecord, 0, len(c.live))
			for key, count := range c.live {
				records = append(records, liveRecord{key, count})
			}
			complete := c.untracked == 0
			c.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				Complete bool         `json:"complete"`
				Records  []liveRecord `json:"records"`
			}{complete, records})
		}), ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
		go func() { _ = c.server.Serve(listener) }()
	}
	go func() {
		defer close(c.done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := c.flush(time.Now()); err != nil {
					errors.LogWarning(context.Background(), "access analytics write failed: ", err)
				}
			case <-c.stop:
				return
			}
		}
	}()
}

func (c *accessCollector) close() error {
	if c.server != nil {
		_ = c.server.Close()
	}
	c.once.Do(func() { close(c.stop) })
	<-c.done
	return c.flush(time.Now())
}

func (c *accessCollector) add(key accessKey, up, down, connections int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.records[key]
	if r == nil {
		if len(c.records) >= accessMaxKeys {
			c.dropped++
			return
		}
		r = &accessRecord{accessKey: key}
		c.records[key] = r
	}
	r.Up += up
	r.Down += down
	r.Connections += connections
	if up > 0 || down > 0 {
		r.LastSeen = time.Now().UnixMilli()
	}
}

// A live flow remains counted through idle periods and half-closes. The
// dispatcher/mux closes its downlink or interrupts the link on final cleanup.
func (c *accessCollector) begin(key accessKey) func() {
	c.mu.Lock()
	tracked := c.live[key] > 0 || len(c.live) < accessMaxKeys
	if tracked {
		c.live[key]++
	} else {
		c.untracked++
	}
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if !tracked {
				c.untracked--
				return
			}
			c.live[key]--
			if c.live[key] == 0 {
				delete(c.live, key)
			}
		})
	}
}

func (c *accessCollector) flush(now time.Time) error {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	if c.pending == nil {
		c.mu.Lock()
		batch := accessBatch{Timestamp: now.UnixMilli(), Interval: 5, Dropped: c.dropped, Records: make([]*accessRecord, 0, len(c.records))}
		for _, r := range c.records {
			batch.Records = append(batch.Records, r)
			if r.LastSeen > batch.Timestamp {
				batch.Timestamp = r.LastSeen
			}
		}
		c.records = make(map[accessKey]*accessRecord)
		c.dropped = 0
		c.mu.Unlock()
		data, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		c.pending = append(data, '\n')
	}
	// Bound disk consumption even when the panel is stopped. Leave unconsumed
	// files intact; a full spool fails visibly instead of deleting history.
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	var size int64
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "traffic-") && strings.HasSuffix(e.Name(), ".jsonl") {
			if info, err := e.Info(); err == nil {
				size += info.Size()
			}
		}
	}
	if size+int64(len(c.pending)) > 256<<20 {
		return fmt.Errorf("access analytics spool reached its 256 MiB limit")
	}
	path := filepath.Join(c.dir, "traffic-"+now.UTC().Format("2006010215")+".jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	// Roll a partial append back so retries never leave an invalid JSON line
	// or double count an already completed record.
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	n, writeErr := f.Write(c.pending)
	if writeErr == nil && n != len(c.pending) {
		writeErr = fmt.Errorf("short access analytics write")
	}
	if writeErr != nil {
		_ = f.Truncate(info.Size())
		_ = f.Close()
		return writeErr
	}
	// A successful append is consumed exactly once by the panel's persisted
	// file offset. A sync failure must not cause this batch to be appended twice.
	c.pending = nil
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (d *DefaultDispatcher) trackAccessLink(ctx context.Context, link *transport.Link, dest net.Destination, outbound string) {
	if d.access == nil || !dest.IsValid() {
		return
	}
	in := session.InboundFromContext(ctx)
	if in == nil || in.User == nil || in.Source.Address == nil || in.Tag == "api" {
		return
	}
	if !in.Source.Address.Family().IsIP() {
		return
	}
	ip, valid := netip.AddrFromSlice(in.Source.Address.IP())
	if !valid {
		return
	}
	key := accessKey{SourceIP: ip.Unmap().String(), Inbound: in.Tag, Email: in.User.Email,
		Target: strings.ToLower(strings.TrimSuffix(dest.Address.String(), ".")), Port: int(dest.Port), Network: dest.Network.String(), Outbound: outbound}
	d.access.add(key, 0, 0, 1)
	// Vision's kernel splice reports its total only when a copy finishes. Use
	// the regular buffer path while analytics is enabled so long downloads
	// also contribute to the five-second live rates. Protocol/flow stay intact.
	in.CanSpliceCopy = 3
	flow := &accessFlow{finish: d.access.begin(key)}
	link.Reader = &accessStatReader{Reader: link.Reader, collector: d.access, key: key, flow: flow}
	link.Writer = &accessStatWriter{Writer: link.Writer, collector: d.access, key: key, flow: flow}
}

type accessFlow struct {
	mu               sync.Mutex
	upDone, downDone bool
	finish           func()
}

func (f *accessFlow) end(up bool) {
	f.mu.Lock()
	if up {
		f.upDone = true
	} else {
		f.downDone = true
	}
	done := f.upDone && f.downDone
	f.mu.Unlock()
	if done {
		f.finish()
	}
}

type accessStatReader struct {
	buf.Reader
	collector *accessCollector
	key       accessKey
	flow      *accessFlow
}

func (r *accessStatReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if n := mb.Len(); n > 0 {
		r.collector.add(r.key, int64(n), 0, 0)
	}
	if err == io.EOF {
		r.flow.end(true)
	}
	return mb, err
}

func (r *accessStatReader) ReadMultiBufferTimeout(t time.Duration) (buf.MultiBuffer, error) {
	if reader, ok := r.Reader.(buf.TimeoutReader); ok {
		mb, err := reader.ReadMultiBufferTimeout(t)
		if n := mb.Len(); n > 0 {
			r.collector.add(r.key, int64(n), 0, 0)
		}
		if err == io.EOF {
			r.flow.end(true)
		}
		return mb, err
	}
	return r.ReadMultiBuffer()
}

func (r *accessStatReader) Interrupt()   { defer r.flow.finish(); common.Interrupt(r.Reader) }
func (r *accessStatReader) Close() error { defer r.flow.end(true); return common.Close(r.Reader) }

type accessStatWriter struct {
	buf.Writer
	collector *accessCollector
	key       accessKey
	flow      *accessFlow
}

func (w *accessStatWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := mb.Len()
	err := w.Writer.WriteMultiBuffer(mb)
	if err == nil && n > 0 {
		w.collector.add(w.key, 0, int64(n), 0)
	}
	return err
}
func (w *accessStatWriter) Close() error { defer w.flow.end(false); return common.Close(w.Writer) }
func (w *accessStatWriter) Interrupt()   { defer w.flow.finish(); common.Interrupt(w.Writer) }

type accessStatCounter struct {
	collector *accessCollector
	key       accessKey
	next      stats.Counter
	value     atomic.Int64
}

func (c *accessStatCounter) Add(n int64) int64 {
	if n > 0 {
		c.collector.add(c.key, 0, n, 0)
	}
	if c.next != nil {
		return c.next.Add(n)
	}
	return c.value.Add(n) - n
}
func (c *accessStatCounter) Value() int64 {
	if c.next != nil {
		return c.next.Value()
	}
	return c.value.Load()
}
func (c *accessStatCounter) Set(n int64) int64 {
	if c.next != nil {
		return c.next.Set(n)
	}
	return c.value.Swap(n)
}
