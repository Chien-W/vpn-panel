package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Per upstream apernet/hysteria:
// tx = client -> server bytes (uplink), rx = server -> client bytes (downlink).
type Hy2TrafficEntry struct {
	Tx int64 `json:"tx"`
	Rx int64 `json:"rx"`
}

type Hy2Client struct {
	baseURL string
	secret  string
	http    *http.Client
}

func NewHy2Client(baseURL, secret string) *Hy2Client {
	return &Hy2Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		http:    &http.Client{Timeout: 6 * time.Second},
	}
}

// FetchTraffic queries GET /traffic (without clear by default so cumulative checkpoints never lose data).
// Returns username -> [uplink(Tx), downlink(Rx)].
func (c *Hy2Client) FetchTraffic(ctx context.Context, clear bool) (map[string][2]int64, error) {
	if c.baseURL == "" {
		return nil, nil
	}
	u := c.baseURL + "/traffic"
	if clear {
		u += "?clear=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hy2 traffic request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hy2 traffic status %d", resp.StatusCode)
	}

	var raw map[string]Hy2TrafficEntry
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode hy2 traffic: %w", err)
	}

	out := make(map[string][2]int64)
	for authID, entry := range raw {
		uname := authID
		v := out[uname]
		v[0] += entry.Tx // uplink (client -> server)
		v[1] += entry.Rx // downlink (server -> client)
		out[uname] = v
	}
	return out, nil
}

func (c *Hy2Client) FetchOnline(ctx context.Context) (map[string]int, error) {
	if c.baseURL == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/online", nil)
	if err != nil {
		return nil, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hy2 online status %d", resp.StatusCode)
	}

	var raw map[string]int
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := make(map[string]int)
	for authID, cnt := range raw {
		out[authID] += cnt
	}
	return out, nil
}
