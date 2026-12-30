package haproxylog

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"time"
)

// DeniedStat is how often HAProxy itself answered one client with a status
// without ever contacting a backend, and when it last did.
type DeniedStat struct {
	Count int
	Last  time.Time
}

// DeniedCounts counts, per client in ips (plain IPv4 or IPv6 keys, as
// CanonicalIP writes them), the requests in the log at path that HAProxy
// answered with status since the given time and that never reached a server
// (the log shows <NOSRV>). That is what an "http-request deny" rule leaves
// behind, so a blocked IP with a non-zero count is proof the block works.
func DeniedCounts(path string, status int, since time.Time, ips map[string]bool) (map[string]DeniedStat, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	needle := " " + strconv.Itoa(status) + " "
	out := make(map[string]DeniedStat)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		raw := sc.Text()
		if !strings.Contains(raw, needle) {
			continue
		}
		// Parsing costs far more than reading the client address, and only
		// listed clients count.
		if a, ok := clientAddr(raw); !ok || !ips[a.String()] {
			continue
		}
		l := parseLine(raw)
		if l.StatusCode != status || l.Server != "<NOSRV>" || !ips[l.ClientIP] {
			continue
		}
		if l.Time.IsZero() || l.Time.Before(since) {
			continue
		}
		s := out[l.ClientIP]
		s.Count++
		if l.Time.After(s.Last) {
			s.Last = l.Time
		}
		out[l.ClientIP] = s
	}
	return out, sc.Err()
}
