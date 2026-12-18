package api

import (
	"net/http"
	"strconv"
	"time"

	"vpn-panel/internal/db"
)

const minuteLayout = "2006-01-02T15:04"

func (s *Server) trafficRange(w http.ResponseWriter, r *http.Request, now time.Time) {
	q := r.URL.Query()
	invalid := func(msg string) { writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg}) }
	failed := func() { writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "流量查询失败"}) }
	var uid int64
	var err error
	if q.Get("user_id") != "" {
		uid, err = strconv.ParseInt(q.Get("user_id"), 10, 64)
		if err != nil || uid < 0 {
			invalid("用户编号无效")
			return
		}
	}
	var did int64
	if q.Has("device_id") {
		did, err = strconv.ParseInt(q.Get("device_id"), 10, 64)
		if err != nil || did <= 0 {
			invalid("设备编号无效")
			return
		}
		var owner int64
		if err = s.store.DB.QueryRow("SELECT user_id FROM usage_devices WHERE id=?", did).Scan(&owner); err != nil || (uid != 0 && uid != owner) {
			invalid("设备与用户不匹配")
			return
		}
		uid = owner
	}
	now = now.Truncate(time.Minute)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	detailedFrom := today.AddDate(0, 0, -29)
	earliest := detailedFrom.Format(time.DateOnly)
	var first string
	if err = s.store.DB.QueryRow("SELECT COALESCE(MIN(day),'') FROM traffic_daily WHERE user_id>0").Scan(&first); err != nil {
		failed()
		return
	}
	if first != "" && first < earliest {
		earliest = first
	}
	from, end := today, now
	switch {
	case q.Has("day"):
		from, err = time.ParseInLocation(time.DateOnly, q.Get("day"), now.Location())
		if err != nil {
			invalid("日期无效")
			return
		}
		end = from.AddDate(0, 0, 1).Add(-time.Minute)
	case q.Has("start") || q.Has("end"):
		from, err = time.ParseInLocation(minuteLayout, q.Get("start"), now.Location())
		if err != nil {
			invalid("请选择开始时间")
			return
		}
		end, err = time.ParseInLocation(minuteLayout, q.Get("end"), now.Location())
		if err != nil {
			invalid("请选择结束时间")
			return
		}
	default:
		days := 1
		if q.Has("days") {
			days, err = strconv.Atoi(q.Get("days"))
			if err != nil || days < 1 || days > 90 {
				invalid("天数无效")
				return
			}
		}
		from = today.AddDate(0, 0, 1-days)
	}
	if from.After(end) || from.After(now) || end.After(today.AddDate(0, 0, 1).Add(-time.Minute)) {
		invalid("时间范围无效，请检查开始和结束时间")
		return
	}
	if end.After(now) {
		end = now
	}
	if (q.Has("day") || q.Has("start")) && from.Format(time.DateOnly) < earliest {
		invalid("所选日期早于可查询范围")
		return
	}
	if (from.Before(detailedFrom) && from.Format("15:04") != "00:00") || (end.Before(detailedFrom) && end.Format("15:04") != "23:59") {
		invalid("超过 30 日的历史流量仅支持整日查询")
		return
	}
	single := from.Format(time.DateOnly) == end.Format(time.DateOnly)
	var points []db.TrafficPoint
	unit := "day"
	if single && !from.Before(detailedFrom) {
		unit = "hour"
		points, err = s.store.SampleHours(from, end, uid, did)
	} else {
		points, err = s.store.RangeDays(from, end, now, uid, did)
		if single {
			unit = "archive"
		}
	}
	if err != nil {
		failed()
		return
	}
	var unallocated db.TrafficPoint
	partial := false
	if did > 0 {
		// Whole days already use the daily totals. Only partial boundaries and
		// single-day hourly views need to account for old unattributed bytes.
		startPartial := from.Hour() != 0 || from.Minute() != 0
		endPartial := end.Before(now) && (end.Hour() != 23 || end.Minute() != 59)
		if startPartial || endPartial || unit == "hour" {
			err = s.store.DB.QueryRow(`SELECT coalesce(sum(up),0),coalesce(sum(down),0) FROM device_unallocated
     WHERE device_id=? AND ((day=? AND ?) OR (day=? AND ?))`, did, from.Format(time.DateOnly), startPartial || single, end.Format(time.DateOnly), endPartial).Scan(&unallocated.UplinkBytes, &unallocated.DownlinkBytes)
			if err != nil {
				failed()
				return
			}
			partial = startPartial || endPartial
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"unallocated": unallocated, "partial": partial, "unit": unit, "points": points, "start": from.Format(minuteLayout), "end": end.Format(minuteLayout),
		"earliest": earliest, "now": now.Format(minuteLayout), "zone": now.Format("UTC-07:00"),
	})
}
