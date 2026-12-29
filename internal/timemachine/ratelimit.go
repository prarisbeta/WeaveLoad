package timemachine

import "net/netip"

const ( // milliseconds
	period = int64(10_000) // http_req_rate(10s)
	expire = int64(30_000) // stick-table expire
)

// Verdicts says, request by request, what the rule would have done. Peak is
// the highest rate each address reached.
type Verdicts struct {
	Refused []bool
	Peak    map[netip.Addr]int
}

type counter struct {
	start, last int64
	curr, prev  int
}

// RateLimit applies the pool's per-address limit to requests sorted by time,
// counting the way HAProxy's frequency counter does.
func RateLimit(reqs []Request, rps int, excludeStatic bool, allow []netip.Prefix) Verdicts {
	v := Verdicts{Refused: make([]bool, len(reqs)), Peak: map[netip.Addr]int{}}
	table := map[netip.Addr]*counter{}
	for i, r := range reqs {
		// "stick-table type ip" holds IPv4 only, so the rule never sees IPv6.
		if !r.IP.Is4() || (excludeStatic && r.Static) {
			continue
		}
		c := table[r.IP]
		if c == nil || r.At-c.last > expire {
			c = &counter{start: r.At, last: r.At}
			table[r.IP] = c
		}
		el := r.At - c.start
		if el >= period {
			if el < 2*period {
				c.prev = c.curr
			} else {
				c.prev = 0
			}
			c.curr = 0
			c.start += el / period * period
			el = r.At - c.start
		}
		rate := c.curr + int(int64(c.prev)*(period-el)/period)
		if rate > v.Peak[r.IP] {
			v.Peak[r.IP] = rate
		}
		if rate > rps && !contains(allow, r.IP) {
			v.Refused[i] = true // the deny runs before track-sc0: not counted
			continue
		}
		c.curr++
		c.last = r.At
	}
	return v
}
