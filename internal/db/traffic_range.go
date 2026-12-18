package db

import (
	"fmt"
	"time"
)

// SampleHours counts only per-user samples. Both bounds include the named
// minute. Legacy SQLite timestamps include a Go timezone and monotonic suffix.
func (s *Store) SampleHours(from, through time.Time, userID, deviceID int64) ([]TrafficPoint, error) {
	if from.After(through) || from.Format(time.DateOnly) != through.Format(time.DateOnly) {
		return nil, fmt.Errorf("expected a single day")
	}
	const minute = "2006-01-02 15:04"
	rows, err := s.DB.Query(`
 SELECT substr(sampled_at,12,2),sum(downlink_bytes),sum(uplink_bytes)
 FROM traffic_samples
 WHERE sampled_at >= ? AND sampled_at < ?
   AND coalesce(user_id,archived_user_id) > 0 AND (? = 0 OR coalesce(user_id,archived_user_id) = ?) AND (?=0 OR device_id=?)
 GROUP BY substr(sampled_at,12,2)`,
		from.Format(minute), through.Add(time.Minute).Format(minute), userID, userID, deviceID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byHour := map[string]TrafficPoint{}
	for rows.Next() {
		var key string
		var p TrafficPoint
		if err := rows.Scan(&key, &p.DownlinkBytes, &p.UplinkBytes); err != nil {
			return nil, err
		}
		byHour[key] = p
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}

	points := make([]TrafficPoint, 0, 24)
	for h := from.Hour(); h <= through.Hour(); h++ {
		key := fmt.Sprintf("%02d", h)
		p := byHour[key]
		p.Label = key + ":00"
		if h == from.Hour() {
			p.Label = from.Format("15:04")
		}
		points = append(points, p)
	}
	return points, nil
}

// RangeDays uses the daily ledger except at partially selected boundaries.
func (s *Store) RangeDays(from, through, now time.Time, userID, deviceID int64) ([]TrafficPoint, error) {
	if from.After(through) {
		return nil, fmt.Errorf("invalid time range")
	}
	dayNum := func(t time.Time) int64 {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix() / 86400
	}
	days := int(dayNum(through)-dayNum(from)) + 1
	points, err := s.dailyTraffic(through, days, userID, deviceID)
	if err != nil {
		return nil, err
	}
	for i := range points {
		d := from.AddDate(0, 0, i)
		points[i].Date = d.Format(time.DateOnly)
		start := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, d.Location())
		end := start.AddDate(0, 0, 1).Add(-time.Minute)
		if !from.After(start) && (!through.Before(end) || !through.Before(now.Truncate(time.Minute))) {
			continue
		}
		if from.After(start) {
			start = from
		}
		if through.Before(end) {
			end = through
		}
		hours, err := s.SampleHours(start, end, userID, deviceID)
		if err != nil {
			return nil, err
		}
		points[i].UplinkBytes = 0
		points[i].DownlinkBytes = 0
		for _, h := range hours {
			points[i].UplinkBytes += h.UplinkBytes
			points[i].DownlinkBytes += h.DownlinkBytes
		}
	}
	return points, nil
}
