package accessgeo

import (
	"os"
	"strings"
	"testing"
)

func TestLocalDatabaseIPv4AndIPv6(t *testing.T) {
	dir:=os.Getenv("ACCESS_GEO_TEST_DIR");if dir=="" {t.Skip("set ACCESS_GEO_TEST_DIR to check the real offline assets")}
	r,err:=New(dir);if err!=nil{t.Fatal(err)};defer r.Close()
	for _,ip:=range []string{"8.8.8.8","223.5.5.5","2001:4860:4860::8888"}{
		if result:=r.Lookup(ip);result==""||result=="未知归属地"{t.Fatalf("no region for %s: %s",ip,result)}
	}
	if !strings.Contains(r.Lookup("223.5.5.5"),"中国"){t.Fatal("IPv4 index endianness mismatch")}
	if r.Lookup("::ffff:8.8.8.8")!=r.Lookup("8.8.8.8"){t.Fatal("mapped IPv4 was not normalized")}
	if r.Lookup("127.0.0.1")!="本机回环"||r.Lookup("192.168.1.1")!="内网地址"{t.Fatal("private IP mislabeled")}
}
