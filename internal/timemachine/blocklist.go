package timemachine

import "net/netip"

// Block applies an address list; the allowlist wins.
func Block(reqs []Request, block, allow []netip.Prefix) Verdicts {
	v := Verdicts{Refused: make([]bool, len(reqs)), Peak: map[netip.Addr]int{}}
	for i, r := range reqs {
		v.Refused[i] = contains(block, r.IP) && !contains(allow, r.IP)
	}
	return v
}
