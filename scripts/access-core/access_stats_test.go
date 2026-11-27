package dispatcher

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

type accessTestReader struct{ n int }

func (r *accessTestReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.n == 0 {
		return nil, io.EOF
	}
	b := buf.New()
	b.Extend(int32(r.n))
	r.n = 0
	return buf.MultiBuffer{b}, nil
}

type accessTestWriter struct{}

func (w *accessTestWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func TestAccessSharedEmailSeparateSources(t *testing.T) {
	c, err := newAccessCollector(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := DefaultDispatcher{access: c}
	for i, ip := range []string{"203.0.113.10", "2001:db8::20"} {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
			Source: net.TCPDestination(net.ParseAddress(ip), 1234), Tag: "in-443-tcp", User: &protocol.MemoryUser{Email: "shared"}, CanSpliceCopy: 2,
		})
		link := &transport.Link{Reader: &accessTestReader{n: (i + 1) * 10}, Writer: &accessTestWriter{}}
		d.trackAccessLink(ctx, link, net.TCPDestination(net.DomainAddress("Example.com"), 443), "direct")
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		buf.ReleaseMulti(mb)
		b := buf.New()
		b.Extend(int32((i + 1) * 100))
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		if session.InboundFromContext(ctx).CanSpliceCopy != 3 {
			t.Fatal("live accounting must not be bypassed by splice")
		}
	}
	if len(c.records) != 2 {
		t.Fatalf("shared subscription sources merged: %d", len(c.records))
	}
	for key, r := range c.records {
		want := int64(10)
		if key.SourceIP == "2001:db8::20" {
			want = 20
		}
		if r.Up != want || r.Down != want*10 || r.Connections != 1 || key.Target != "example.com" {
			t.Fatalf("incorrect source record: %+v", r)
		}
	}
	now := time.Now().Add(time.Second)
	if err := c.flush(now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(c.dir, "traffic-"+now.UTC().Format("2006010215")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var batch accessBatch
	if err := json.Unmarshal(data, &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Records) != 2 || batch.Timestamp != now.UnixMilli() {
		t.Fatalf("bad spool: %+v", batch)
	}
	if len(c.records) != 0 {
		t.Fatal("flushed traffic was not drained")
	}
}

func TestAccessLiveIdleHalfCloseAndCleanup(t *testing.T) {
	c, err := newAccessCollector(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := DefaultDispatcher{access: c}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Source: net.TCPDestination(net.ParseAddress("203.0.113.9"), 1234), Tag: "in", User: &protocol.MemoryUser{Email: "u"}})
	link := &transport.Link{Reader: &accessTestReader{n: 10}, Writer: &accessTestWriter{}}
	d.trackAccessLink(ctx, link, net.TCPDestination(net.DomainAddress("example.com"), 443), "direct")
	if len(c.live) != 1 {
		t.Fatal("new idle flow missing")
	}
	for _, r := range c.records {
		if r.LastSeen != 0 {
			t.Fatal("connection creation changed traffic time")
		}
	}
	mb, _ := link.Reader.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	var trafficTime int64
	for _, r := range c.records {
		trafficTime = r.LastSeen
	}
	if trafficTime == 0 {
		t.Fatal("traffic time missing")
	}
	_, _ = link.Reader.ReadMultiBuffer() // EOF is only the upload half-close.
	if len(c.live) != 1 {
		t.Fatal("half-closed flow prematurely removed")
	}
	if err := c.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(c.live) != 1 {
		t.Fatal("idle/flush cleared current flow")
	}
	link.Writer.(*accessStatWriter).Close()
	link.Reader.(*accessStatReader).Interrupt() // repeated cleanup must be idempotent.
	if len(c.live) != 0 {
		t.Fatal("ended flow remained current")
	}
	if len(c.records) != 0 {
		t.Fatal("closure advanced traffic time")
	}
}

func TestAccessWriteFailureRetriedWithoutLoss(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "spool")
	c, err := newAccessCollector(dir)
	if err != nil {
		t.Fatal(err)
	}
	c.add(accessKey{SourceIP: "203.0.113.1", Target: "example.com"}, 10, 20, 1)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := c.flush(time.Now()); err == nil {
		t.Fatal("expected missing spool error")
	}
	if c.pending == nil {
		t.Fatal("unwritten traffic was discarded")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	if c.pending != nil {
		t.Fatal("successful batch retained for duplicate replay")
	}
}

func TestAccessDisabledLeavesLinkUnchanged(t *testing.T) {
	d := DefaultDispatcher{}
	r := &accessTestReader{n: 5}
	w := &accessTestWriter{}
	link := &transport.Link{Reader: r, Writer: w}
	d.trackAccessLink(context.Background(), link, net.TCPDestination(net.DomainAddress("example.com"), 443), "direct")
	if link.Reader != r || link.Writer != w {
		t.Fatal("disabled collector changed traffic path")
	}
}
