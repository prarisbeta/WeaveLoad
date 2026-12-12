package security

import (
	"fmt"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/security/crawler"
)

// checkCrawlers raises fake_crawler once per IP in this tick's lines whose
// User-Agent names a known AI crawler but whose address the crawler's own
// published method does not back. Unknown verdicts stay silent.
func (r *Runner) checkCrawlers(lines []haproxylog.Line, now time.Time) []Detection {
	if r.Crawlers == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Detection
	for _, l := range lines {
		if l.ClientIP == "" || seen[l.ClientIP] {
			continue
		}
		if r.Allowlist != nil && r.Allowlist.Contains(l.ClientIP) {
			continue
		}
		c, ok := crawler.ByUA(l.UserAgent)
		if !ok {
			continue
		}
		seen[l.ClientIP] = true
		if r.Crawlers.Check(c, l.ClientIP) != crawler.Fake {
			continue
		}
		out = append(out, Detection{
			Rule:        RuleFakeCrawler,
			Severity:    SeverityHigh,
			SubjectType: SubjectIP,
			Subject:     l.ClientIP,
			Pool:        l.Backend,
			Frontend:    l.Frontend,
			Host:        l.Host,
			FirstSeen:   now,
			LastSeen:    now,
			Count:       1,
			Evidence:    map[string]any{"claimed": c.Name, "user_agent": l.UserAgent},
			SampleLines: []string{l.Raw},
			Fingerprint: fmt.Sprintf("%s|%s|%d", RuleFakeCrawler, l.ClientIP, now.Truncate(time.Hour).Unix()),
		})
	}
	return out
}
