package api

import (
	"net"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
	"vpn-panel/internal/db"
)

// File-backed searchers use a seek cursor. Keep them local to this admin request.
func addRegions(dir string, list []db.IPActivity) {
	v4, _ := xdb.NewWithFileOnly(xdb.IPv4, filepath.Join(dir, "ip2region_v4.xdb"))
	v6, _ := xdb.NewWithFileOnly(xdb.IPv6, filepath.Join(dir, "ip2region_v6.xdb"))
	if v4 != nil {
		defer v4.Close()
	}
	if v6 != nil {
		defer v6.Close()
	}
	local := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			local[prefix.Addr().Unmap()] = true
		}
	}
	for i := range list {
		row := &list[i]
		ip, err := netip.ParseAddr(row.ClientIP)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		row.Self = local[ip] || ip.IsLoopback()
		if label := localNetwork(ip); label != "" {
			row.GeoLabel = label
			continue
		}
		reader := v4
		if ip.Is6() {
			reader = v6
		}
		if reader == nil {
			continue
		}
		if value, err := reader.Search(ip.String()); err == nil {
			row.GeoLabel, row.ISP = splitRegion(value)
		}
	}
}

func localNetwork(ip netip.Addr) string {
	switch {
	case ip.IsLoopback():
		return "服务器本机"
	case netip.MustParsePrefix("100.64.0.0/10").Contains(ip):
		return "共享地址段"
	case ip.IsPrivate() || !ip.IsGlobalUnicast():
		return "内网或保留地址"
	}
	return ""
}

// ip2region data format: country|province|city|ISP|ISO code.
func splitRegion(value string) (string, string) {
	fields := strings.Split(value, "|")
	if len(fields) < 4 {
		return "", ""
	}
	var parts []string
	for _, item := range fields[:3] {
		if item != "" && item != "0" && (len(parts) == 0 || parts[len(parts)-1] != item) {
			parts = append(parts, item)
		}
	}
	isp := fields[3]
	if isp == "0" {
		isp = ""
	}
	return strings.Join(parts, " · "), isp
}
