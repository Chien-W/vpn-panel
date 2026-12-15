package api

import (
	"testing"
	"vpn-panel/internal/db"
)

func TestOfflineRegions(t *testing.T) {
	city, isp := splitRegion("中国|福建省|福州市|中国电信|CN")
	if city != "中国 · 福建省 · 福州市" || isp != "中国电信" {
		t.Fatal(city, isp)
	}
	city, isp = splitRegion("Japan|Tokyo|Tokyo|0|JP")
	if city != "Japan · Tokyo" || isp != "" {
		t.Fatal(city, isp)
	}
	rows := []db.IPActivity{{ClientIP: "::1"}, {ClientIP: "192.168.1.4"}, {ClientIP: "203.0.113.7"}}
	addRegions(t.TempDir(), rows)
	if rows[0].GeoLabel != "服务器本机" || rows[1].GeoLabel == "" || rows[2].GeoLabel != "" {
		t.Fatal(rows)
	}
}
