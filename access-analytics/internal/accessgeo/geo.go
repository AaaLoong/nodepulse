// Package accessgeo performs coarse, offline IP geolocation against IP2Region
// xdb v2/v3 files. The binary layout follows the Apache-2.0 IP2Region searcher:
// https://github.com/lionsoul2014/ip2region/tree/6a276cc7c4f9f2d7ff1d8ace14b91af59752f943/binding/golang/xdb
package accessgeo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type database struct {
	file   *os.File
	vector []byte
	size   int64
	width  int
}
type Resolver struct {
	v4, v6 *database
	mu     sync.Mutex
	cache  map[string]string
}

func New(dir string) (*Resolver, error) {
	r := &Resolver{cache: make(map[string]string)}
	var err error
	r.v4, err = open(filepath.Join(dir, "ip2region_v4.xdb"), 4)
	if err != nil {
		return nil, err
	}
	r.v6, err = open(filepath.Join(dir, "ip2region_v6.xdb"), 16)
	if err != nil {
		r.v4.file.Close()
		return nil, err
	}
	return r, nil
}

func open(path string, width int) (*database, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*database, error) { f.Close(); return nil, err }
	info, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	header := make([]byte, 256)
	if _, err = f.ReadAt(header, 0); err != nil {
		return fail(err)
	}
	version := binary.LittleEndian.Uint16(header)
	if (version != 2 && version != 3) || binary.LittleEndian.Uint16(header[2:]) != 1 {
		return fail(fmt.Errorf("unsupported IP2Region format"))
	}
	if version == 3 && (int(binary.LittleEndian.Uint16(header[16:])) != map[int]int{4: 4, 16: 6}[width] || binary.LittleEndian.Uint16(header[18:]) != 4) {
		return fail(fmt.Errorf("IP2Region address/pointer version mismatch"))
	}
	if version == 2 && width != 4 {
		return fail(fmt.Errorf("IPv6 needs xdb v3"))
	}
	vector := make([]byte, 256*256*8)
	if _, err = f.ReadAt(vector, 256); err != nil {
		return fail(err)
	}
	return &database{file: f, vector: vector, size: info.Size(), width: width}, nil
}

func (r *Resolver) Close() {
	if r.v4 != nil {
		r.v4.file.Close()
	}
	if r.v6 != nil {
		r.v6.file.Close()
	}
}
func (r *Resolver) Lookup(value string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if location, ok := r.cache[value]; ok {
		return location
	}
	ip, err := netip.ParseAddr(value)
	if err != nil {
		return "未知归属地"
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return "本机回环"
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return "内网地址"
	}
	db := r.v6
	var raw []byte
	if ip.Is4() {
		db = r.v4
		v := ip.As4()
		raw = v[:]
	} else {
		v := ip.As16()
		raw = v[:]
	}
	region := db.lookup(raw)
	parts := make([]string, 0, 5)
	seen := map[string]bool{}
	for _, part := range strings.Split(region, "|") {
		part = strings.TrimSpace(part)
		if part != "" && part != "0" && !seen[part] {
			parts = append(parts, part)
			seen[part] = true
		}
	}
	location := strings.Join(parts, " · ")
	if location == "" {
		location = "未知归属地"
	}
	if len(r.cache) >= 2048 {
		r.cache = make(map[string]string)
	}
	r.cache[value] = location
	return location
}
func (d *database) lookup(ip []byte) string {
	if d == nil {
		return ""
	}
	idx := (int(ip[0])*256 + int(ip[1])) * 8
	start := int64(binary.LittleEndian.Uint32(d.vector[idx:]))
	end := int64(binary.LittleEndian.Uint32(d.vector[idx+4:]))
	size := int64(d.width*2 + 6)
	if start < 256+256*256*8 || end < start || end+size > d.size {
		return ""
	}
	compare := func(b []byte) int {
		if d.width == 4 {
			a := binary.BigEndian.Uint32(ip)
			v := binary.LittleEndian.Uint32(b)
			if a < v {
				return -1
			}
			if a > v {
				return 1
			}
			return 0
		}
		return bytes.Compare(ip, b)
	}
	lo, hi := int64(0), (end-start)/size
	entry := make([]byte, size)
	for lo <= hi {
		mid := (lo + hi) / 2
		if _, err := d.file.ReadAt(entry, start+mid*size); err != nil {
			return ""
		}
		if compare(entry[:d.width]) < 0 {
			hi = mid - 1
		} else if compare(entry[d.width:d.width*2]) > 0 {
			lo = mid + 1
		} else {
			n := int64(binary.LittleEndian.Uint16(entry[d.width*2:]))
			ptr := int64(binary.LittleEndian.Uint32(entry[d.width*2+2:]))
			if n == 0 || ptr < 0 || ptr+n > d.size {
				return ""
			}
			data := make([]byte, n)
			if _, err := d.file.ReadAt(data, ptr); err != nil {
				return ""
			}
			return string(data)
		}
	}
	return ""
}
