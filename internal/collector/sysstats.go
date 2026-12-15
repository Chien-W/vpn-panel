package collector

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"vpn-panel/internal/config"
)

type SystemStats struct {
	CPUPercent          int     `json:"cpu_percent"`
	MemPercent          int     `json:"mem_percent"`
	DiskPercent         int     `json:"disk_percent"`
	PanelMemMB          float64 `json:"panel_mem_mb"`
	XrayActive          bool    `json:"xray_active"`
	XraySecondaryActive bool    `json:"xray_secondary_active"`
	HysteriaActive      bool    `json:"hysteria_active"`
	OSArch              string  `json:"os_arch"`
}

var (
	cpuMu     sync.Mutex
	prevTotal uint64
	prevIdle  uint64
	lastCPU   int
	lastAt    time.Time
)

func ReadSystemStats(devMode bool, services config.SyncerConfig) SystemStats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	st := SystemStats{
		PanelMemMB: float64(ms.Alloc) / (1024 * 1024),
		OSArch:     runtime.GOOS + "/" + runtime.GOARCH,
	}

	var fs syscall.Statfs_t
	if err := syscall.Statfs("/", &fs); err == nil && fs.Blocks > 0 {
		used := fs.Blocks - fs.Bfree
		st.DiskPercent = int((used * 100) / fs.Blocks)
	}

	if runtime.GOOS == "linux" {
		st.CPUPercent = readLinuxCPUPercent()
		st.MemPercent = readLinuxMemPercent()
		st.XrayActive = isServiceActive(services.XrayMainService)
		st.XraySecondaryActive = isServiceActive(services.XraySecondaryService)
		st.HysteriaActive = isServiceActive(services.HysteriaService)
	} else if devMode {
		st.CPUPercent = 28
		st.MemPercent = 48
		st.XrayActive = true
		st.XraySecondaryActive = true
		st.HysteriaActive = true
	}
	return st
}

// readLinuxCPUPercent computes real CPU utilization from /proc/stat deltas.
func readLinuxCPUPercent() int {
	cpuMu.Lock()
	defer cpuMu.Unlock()

	if time.Since(lastAt) < 3*time.Second && !lastAt.IsZero() {
		return lastCPU
	}
	total, idle, ok := sampleProcStat()
	if !ok {
		return lastCPU
	}
	if prevTotal == 0 {
		prevTotal, prevIdle = total, idle
		time.Sleep(150 * time.Millisecond)
		total, idle, ok = sampleProcStat()
		if !ok {
			return 0
		}
	}
	dt := total - prevTotal
	di := idle - prevIdle
	prevTotal, prevIdle = total, idle
	lastAt = time.Now()
	if dt == 0 {
		return lastCPU
	}
	pct := int(((dt - di) * 100) / dt)
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	lastCPU = pct
	return pct
}

func sampleProcStat() (uint64, uint64, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	lines := strings.SplitN(string(b), "\n", 2)
	if len(lines) == 0 {
		return 0, 0, false
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	return total, idle, true
}

func readLinuxMemPercent() int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var total, avail int64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
		}
	}
	if total <= 0 {
		return 0
	}
	return int(((total - avail) * 100) / total)
}

func isServiceActive(name string) bool {
	if name == "" {
		return false
	}
	out, err := exec.Command("systemctl", "is-active", name).Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "active"
}
