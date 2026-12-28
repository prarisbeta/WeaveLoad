package haproxycfg

import (
	"fmt"
	"strconv"
	"strings"
)

// Layer marks record in the access log which GUI rule refused a request. A
// mark only sets a transaction variable under the same condition as the rule
// that follows it, so it never changes what happens to a request.
const (
	layerMark = "# haproxy-gui:layer"

	// layerLogFormat is "option httplog" with the two variables added before
	// the request, where nothing a client sends can take their place.
	layerLogFormat = `log-format "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs gui=%[var(txn.gui_layer)]/%[var(txn.gui_ip)] %{+Q}r"`
)

// HasLayerMarks reports whether layer logging is on.
func HasLayerMarks(content string) bool { return strings.Contains(content, layerMark) }

// StripLayerMarks removes every line EnsureLayerMarks added.
func StripLayerMarks(content string) string {
	lines := strings.Split(content, "\n")
	out := lines[:0:0]
	for _, l := range lines {
		if !strings.HasSuffix(strings.TrimRight(l, "\r"), layerMark) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// EnsureLayerMarks marks every refusal the GUI wrote and makes the named
// frontends log the mark. It starts from a stripped text, so calling it again
// after other edits brings the marks up to date. It refuses to replace a
// log-format someone else wrote; a frontend in mode tcp is skipped.
func EnsureLayerMarks(content string, frontends []string) (string, error) {
	lines := strings.Split(StripLayerMarks(content), "\n")
	eol := ""
	if strings.Contains(content, "\r\n") {
		eol = "\r"
	}
	at := map[int]bool{} // line indexes the frontend lines go before
	for _, f := range frontends {
		start, end := frontendRange(lines, f)
		if start < 0 {
			return content, fmt.Errorf("no frontend %q found", f)
		}
		pos, tcp := end, false
		for i := start + 1; i < end; i++ {
			fields := strings.Fields(lines[i])
			if len(fields) > 1 && fields[0] == "mode" && fields[1] == "tcp" {
				tcp = true
			}
			switch directive(lines[i]) {
			case "log-format":
				return content, fmt.Errorf("frontend %q sudah memakai log-format sendiri", f)
			case "http-request", "http-response", "filter", "use_backend", "default_backend":
				if pos == end {
					pos = i
				}
			}
		}
		if !tcp {
			at[pos] = true
		}
	}

	var out []string
	add := func(indent, text string) { out = append(out, indent+text+" "+layerMark+eol) }
	frontLines := func() {
		add("    ", layerLogFormat)
		add("    ", "http-request set-var(txn.gui_ip) req.hdr_ip(CF-Connecting-IP) if { src "+CloudflareCIDRs+" }")
	}
	block, rate, section := "", 0, ""
	for i, l := range lines {
		if at[i] {
			frontLines()
		}
		text := strings.TrimSpace(l)
		if kind, ok := sectionHeader(l); ok {
			section, rate = kind, 0
		}
		if section == "defaults" && directive(l) == "log-format" {
			return content, fmt.Errorf("bagian defaults sudah memakai log-format sendiri")
		}
		switch {
		case strings.Contains(l, BlocklistBegin):
			block = "ip"
		case strings.Contains(l, GeoBegin):
			block = "geo"
		case strings.Contains(l, TrapBegin), strings.Contains(l, CrawlerBegin):
			block = "bot"
		case strings.Contains(l, WAFBegin):
			block = "waf"
		case strings.Contains(l, BlocklistEnd), strings.Contains(l, GeoEnd), strings.Contains(l, TrapEnd), strings.Contains(l, WAFEnd), strings.Contains(l, CrawlerEnd), strings.Contains(l, ChallengeEnd):
			block = ""
		}
		if n := rateLimitSpan(text); n > 0 {
			rate = n
		}
		indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		if code, cond := layerOf(text, block, rate > 0); code != "" {
			add(indent, "http-request set-var(txn.gui_layer) str("+code+") if "+cond)
		}
		out = append(out, l)
		if block == "waf" && strings.HasPrefix(text, "http-request send-spoe-group") {
			add(indent, "http-request set-var(txn.gui_layer) str(waflog) if "+WAFDenyBase)
		}
		if rate > 0 {
			rate--
		}
	}
	if at[len(lines)] {
		frontLines()
	}
	return strings.Join(out, "\n"), nil
}

// rateLimitSpan is the number of lines of the rate limit block that the
// marker line starts, or 0 for any other line.
func rateLimitSpan(text string) int {
	m := rateLimitMarkerRE.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	ignore, _ := strconv.ParseBool(m[3])
	static, _ := strconv.ParseBool(m[4])
	return (&RateLimit{IgnoreCloudflare: ignore, ExcludeStatic: static}).LineCount()
}

// layerOf names the layer of a GUI refusal line and returns its condition.
func layerOf(text, block string, rate bool) (code, cond string) {
	f := strings.Fields(text)
	if len(f) < 2 || f[0] != "http-request" || (f[1] != "deny" && f[1] != "tarpit" && f[1] != "return") {
		return "", ""
	}
	_, cond, found := strings.Cut(text, " if ")
	if !found {
		return "", ""
	}
	cond, _, _ = strings.Cut(cond, " #")
	switch {
	case block == "ip", rate && strings.Contains(text, "deny_status 403"):
		return "ip", cond
	case rate:
		return "lim", cond
	case block == "bot":
		return "bot", cond
	case block == "geo":
		return "geo", cond
	case block == "waf" && strings.Contains(text, WAFDenyMark):
		return "waf", cond
	}
	return "", ""
}
