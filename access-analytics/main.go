package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nodepulse/access-analytics/internal/accessanalytics"
	"nodepulse/access-analytics/internal/accessgeo"
)

func parseFilter(r *http.Request, now int64) (accessanalytics.Filter, error) {
	q := r.URL.Query()
	f := accessanalytics.Filter{Inbound: strings.TrimSpace(q.Get("inbound")), SourceIP: strings.TrimSpace(q.Get("source_ip")), Email: q.Get("email"), Search: strings.TrimSpace(q.Get("search"))}
	if raw := q.Get("emails"); raw != "" {
		if json.Unmarshal([]byte(raw), &f.Emails) != nil || len(f.Emails) == 0 || len(f.Emails) > 128 {
			return f, errors.New("客户端身份筛选无效")
		}
		for _, email := range f.Emails {
			if len(email) == 0 || len(email) > 254 {
				return f, errors.New("客户端身份筛选无效")
			}
		}
	}
	if len(r.URL.RawQuery) > 4096 || len(f.Inbound) > 128 || len(f.SourceIP) > 64 || len(f.Email) > 254 || len(f.Search) > 200 {
		return f, errors.New("筛选条件过长")
	}
	if f.SourceIP != "" {
		ip, err := netip.ParseAddr(f.SourceIP)
		if err != nil {
			return f, errors.New("来源地址格式不正确")
		}
		f.SourceIP = ip.Unmap().String()
	}
	if q.Get("since") == "" && q.Get("until") == "" {
		hours := 24
		if q.Get("hours") != "" {
			v, err := strconv.Atoi(q.Get("hours"))
			if err != nil || v < 1 || v > 744 {
				return f, errors.New("请选择不超过三十一天的时间范围")
			}
			hours = v
		}
		f.Since = now - int64(hours)*3600000
		return f, nil
	}
	f.Since, f.Until = now-86400000, now
	for key, value := range map[string]*int64{"since": &f.Since, "until": &f.Until} {
		if raw := q.Get(key); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return f, errors.New("时间格式不正确")
			}
			*value = n
		}
	}
	if f.Since <= 0 || f.Until <= f.Since || f.Until-f.Since > 31*86400000 || f.Until > now+300000 {
		return f, errors.New("请选择不超过三十一天的有效时间范围")
	}
	return f, nil
}

func handler(service *accessanalytics.Service, geoReady bool) http.Handler {
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, status int, value any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(value)
	}
	query := func(applications bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			f, err := parseFilter(r, time.Now().UnixMilli())
			if err != nil {
				write(w, 400, map[string]any{"error": err.Error()})
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			if applications {
				page := 1
				if raw := r.URL.Query().Get("page"); raw != "" {
					page, err = strconv.Atoi(raw)
				}
				app := r.URL.Query().Get("application")
				if err != nil || page < 1 || page > 100000 || len(app) > 64 {
					write(w, 400, map[string]any{"error": "应用或页码不正确"})
					return
				}
				result, err := service.QueryApplications(ctx, f, app, page, 20)
				if err != nil {
					write(w, 400, map[string]any{"error": err.Error()})
					return
				}
				write(w, 200, result)
				return
			}
			result, err := service.Query(ctx, f)
			if err != nil {
				log.Printf("access analytics query: %v", err)
				write(w, 503, map[string]any{"error": "接入流量查询暂不可用"})
				return
			}
			write(w, 200, struct {
				*accessanalytics.Snapshot
				GeoReady bool `json:"geo_ready"`
			}{result, geoReady})
		}
	}
	mux.HandleFunc("GET /snapshot", query(false))
	mux.HandleFunc("GET /applications", query(true))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, map[string]any{"ok": true, "geo_ready": geoReady})
	})
	return mux
}

func main() {
	stateDir := flag.String("state-dir", "/var/lib/nodepulse/access-analytics", "private analytics directory")
	geoDir := flag.String("geo-dir", "/var/lib/nodepulse/access-geo", "offline IP2Region assets")
	flag.Parse()
	syscall.Umask(0077)
	if err := os.MkdirAll(*stateDir, 0700); err != nil {
		log.Fatal(err)
	}
	service, err := accessanalytics.New(filepath.Join(*stateDir, "spool"), filepath.Join(*stateDir, "analytics.db"), *geoDir)
	if err != nil {
		log.Fatal(err)
	}
	defer service.Close()
	geo, err := accessgeo.New(*geoDir)
	if err == nil {
		service.SetGeoResolver(geo.Lookup)
		defer geo.Close()
	} else {
		log.Printf("access geolocation unavailable: %v", err)
	}
	socket := filepath.Join(*stateDir, "analytics.sock")
	if conn, err := net.DialTimeout("unix", socket, time.Second); err == nil {
		conn.Close()
		log.Fatal("analytics socket already active")
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			log.Fatal("refusing to replace non-socket path")
		}
		if err = os.Remove(socket); err != nil {
			log.Fatal(err)
		}
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	poll := func() {
		if err := service.Ingest(); err != nil {
			log.Printf("access analytics ingest: %v", err)
		}
	}
	poll()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				poll()
			}
		}
	}()
	server := &http.Server{Handler: handler(service, geo != nil), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	go func() {
		<-ctx.Done()
		shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_ = server.Shutdown(shutdown)
	}()
	fmt.Println("nodepulse access analytics listening on private Unix socket")
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
