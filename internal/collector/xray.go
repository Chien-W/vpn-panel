package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

type XrayStatItem struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
}

type XrayStatsResult struct {
	UserTraffic    map[string][2]int64 // username -> [uplink, downlink]
	InboundTraffic map[string][2]int64 // inboundTag -> [uplink, downlink]
}

// QueryXrayStats invokes `<xrayBin> api statsquery -s <server> -reset` and parses JSON output.
func QueryXrayStats(ctx context.Context, xrayBin, server string, reset bool) (*XrayStatsResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	args := []string{"api", "statsquery", "-s", server}
	if reset {
		args = append(args, "-reset")
	}
	cmd := exec.CommandContext(ctx, xrayBin, args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("xray statsquery %s: %w", server, err)
	}

	var parsed struct {
		Stat []XrayStatItem `json:"stat"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, fmt.Errorf("parse xray stats json: %w", err)
	}

	res := &XrayStatsResult{
		UserTraffic:    make(map[string][2]int64),
		InboundTraffic: make(map[string][2]int64),
	}
	for _, st := range parsed.Stat {
		parts := strings.Split(st.Name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		kind, key, dir := parts[0], parts[1], parts[3]
		idx := 0
		if dir == "downlink" {
			idx = 1
		} else if dir != "uplink" {
			continue
		}

		switch kind {
		case "user":
			uname := strings.TrimSuffix(key, "@vpn")
			v := res.UserTraffic[uname]
			v[idx] += st.Value
			res.UserTraffic[uname] = v
		case "inbound":
			v := res.InboundTraffic[key]
			v[idx] += st.Value
			res.InboundTraffic[key] = v
		}
	}
	return res, nil
}
