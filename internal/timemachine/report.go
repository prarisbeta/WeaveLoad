package timemachine

import (
	"net/netip"
	"slices"
	"sort"
	"time"
)

const topRows = 100

// IPRow is one refused address.
type IPRow struct {
	IP             string
	Requests       int
	Refused        int
	Peak           int // highest rate per 10 s, 0 for a block rule
	Country        string
	LikelyCustomer bool
}

// Hour is one bar of the chart.
type Hour struct {
	At              time.Time
	Passed, Refused int
}

// Point is the outcome at another limit.
type Point struct{ RPS, Refused, IPs int }

// Accuracy compares the live rule's simulation with the 429s in the log.
// Matched, Missed and Extra count addresses.
type Accuracy struct{ Logged, Simulated, Matched, Missed, Extra int }

// DetectionRow is one subject a detector rule would have flagged.
type DetectionRow struct {
	Rule, Subject string
	Count         int
}

// Report is what one simulation found.
type Report struct {
	Assessed, Unassessed int
	Refused, RefusedIPs  int
	Customers            int // refused addresses that look like real customers
	Hours                []Hour
	Top                  []IPRow
	Compare              []Point
	Accuracy             *Accuracy
	Detections           []DetectionRow
	DetectionTotal       int
	From                 time.Time // detector run cut to the newest lines: where it starts
	IPv6                 int       // requests the limit cannot see
}

// Facts is what is known about an address outside the log.
type Facts interface {
	Suspicious(ip string) bool
	Country(ip string) string
}

// Summarize counts the verdicts of requests sorted by time.
func Summarize(reqs []Request, v Verdicts, unassessed int, f Facts) Report {
	type tally struct{ total, fine, refused int }
	rep := Report{Assessed: len(reqs), Unassessed: unassessed}
	ips := map[netip.Addr]*tally{}
	for i, r := range reqs {
		t := ips[r.IP]
		if t == nil {
			t = &tally{}
			ips[r.IP] = t
		}
		t.total++
		if r.Status >= 200 && r.Status < 400 {
			t.fine++
		}
		at := time.UnixMilli(r.At).Truncate(time.Hour)
		if n := len(rep.Hours); n == 0 || !rep.Hours[n-1].At.Equal(at) {
			rep.Hours = append(rep.Hours, Hour{At: at})
		}
		h := &rep.Hours[len(rep.Hours)-1]
		if v.Refused[i] {
			t.refused++
			rep.Refused++
			h.Refused++
		} else {
			h.Passed++
		}
	}
	for ip, t := range ips {
		if t.refused == 0 {
			continue
		}
		rep.RefusedIPs++
		rep.Top = append(rep.Top, IPRow{IP: ip.String(), Requests: t.total, Refused: t.refused, Peak: v.Peak[ip],
			// At least 10 requests and 80% answered 2xx or 3xx.
			LikelyCustomer: t.total >= 10 && t.fine*5 >= t.total*4})
	}
	sort.Slice(rep.Top, func(i, j int) bool {
		if rep.Top[i].Refused != rep.Top[j].Refused {
			return rep.Top[i].Refused > rep.Top[j].Refused
		}
		return rep.Top[i].IP < rep.Top[j].IP
	})
	// shortcut: facts are looked up for every candidate, so the customer count
	// is exact; cache them if a rule ever refuses tens of thousands of hosts.
	for i := range rep.Top {
		if rep.Top[i].LikelyCustomer && f.Suspicious(rep.Top[i].IP) {
			rep.Top[i].LikelyCustomer = false
		}
		if rep.Top[i].LikelyCustomer {
			rep.Customers++
		}
	}
	// A copy, so the job does not keep every refused address alive.
	rep.Top = slices.Clone(rep.Top[:min(len(rep.Top), topRows)])
	for i := range rep.Top {
		rep.Top[i].Country = f.Country(rep.Top[i].IP)
	}
	return rep
}

// CompareAccuracy returns nil when the log holds no rate-limit 429 to compare.
func CompareAccuracy(reqs []Request, v Verdicts, logged map[netip.Addr]int) *Accuracy {
	if len(logged) == 0 {
		return nil
	}
	a := &Accuracy{}
	simulated := map[netip.Addr]bool{}
	for i, r := range reqs {
		if v.Refused[i] {
			a.Simulated++
			simulated[r.IP] = true
		}
	}
	for ip, n := range logged {
		a.Logged += n
		if simulated[ip] {
			a.Matched++
		} else {
			a.Missed++
		}
	}
	for ip := range simulated {
		if logged[ip] == 0 {
			a.Extra++
		}
	}
	return a
}
