package web

import (
	"time"

	"haproxy-gui/internal/store"
)

// eventTrend counts security events per hour, oldest bucket first. The last
// bucket covers the hour ending at now. Events older than the window, or
// stamped after now, are ignored.
func eventTrend(events []store.SecurityEvent, now time.Time, hours int) []int {
	counts := make([]int, hours)
	for _, ev := range events {
		age := now.Sub(ev.LastSeen)
		if age < 0 {
			continue
		}
		h := int(age / time.Hour)
		if h >= hours {
			continue
		}
		counts[hours-1-h]++
	}
	return counts
}
