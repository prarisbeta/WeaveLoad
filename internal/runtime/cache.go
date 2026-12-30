package runtime

import (
	"regexp"
	"strconv"
	"strings"
)

// CacheUse is what one "cache" section holds now.
type CacheUse struct {
	Objects int
	Bytes   int64 // whole 1 kB blocks of the unexpired objects
}

var (
	cacheHeadRE  = regexp.MustCompile(`^0x[0-9a-f]+: (\S+) \(shctx:`)
	cacheEntryRE = regexp.MustCompile(` size:\d+ \((\d+) blocks\).* expire:(-?\d+)`)
)

// ShowCache reads "show cache", keyed by cache name. The "available blocks"
// figure there does not go down as objects are stored, so use is summed from
// the objects themselves.
func (c *Client) ShowCache() (map[string]CacheUse, error) {
	out, err := c.run("show cache")
	if err != nil {
		return nil, err
	}
	uses, name := map[string]CacheUse{}, ""
	for _, line := range strings.Split(out, "\n") {
		if m := cacheHeadRE.FindStringSubmatch(line); m != nil {
			name = m[1]
			uses[name] = CacheUse{}
		} else if m := cacheEntryRE.FindStringSubmatch(line); m != nil && name != "" {
			blocks, _ := strconv.ParseInt(m[1], 10, 64)
			if left, _ := strconv.Atoi(m[2]); left > 0 {
				u := uses[name]
				uses[name] = CacheUse{Objects: u.Objects + 1, Bytes: u.Bytes + blocks*1024}
			}
		}
	}
	return uses, nil
}
