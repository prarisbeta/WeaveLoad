// Package haproxylog reads and filters the HAProxy traffic log written by
// rsyslog (HAProxy itself only ever emits to syslog — see the "log"
// directive in haproxy.cfg's global section). It never writes to the log,
// only reads it, line by line, newest-first.
package haproxylog

import (
	"bufio"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Line is one parsed log entry. Time and StatusCode are zero when the line
// doesn't match HAProxy's httplog format (startup/admin messages, for
// instance), but Raw always holds the full original line. ClientIP, Frontend,
// Backend, Server, Method, Path and the timers are only populated when the
// full httplog regex matches — a line can have a valid Time/StatusCode from
// the looser fallback matchers above while still leaving these zero.
type Line struct {
	Raw        string
	Time       time.Time
	StatusCode int
	Bytes      int64 // bytes sent to the client, headers included

	ClientIP string
	Host     string // first captured request header ("{host|...}"), if any
	// UserAgent, AcceptLanguage and HeaderHash are the next captured headers
	// (see haproxycfg.SetFingerprint). They are empty for logs written before
	// the capture was installed. UserAgent is cut at 128 characters.
	UserAgent      string
	AcceptLanguage string
	HeaderHash     string
	Frontend       string
	Backend        string
	Server         string
	Method         string
	Path           string
	Target         string // raw request target, query string included (Path has it stripped)

	// Timers, in milliseconds, as HAProxy's httplog reports them:
	// Tq/Tw/Tc/Tr/Tt. -1 means "not applicable" per HAProxy's own convention.
	Tq, Tw, Tc, Tr, Tt int
	Termination        string

	// Layer is the GUI rule that refused (or, "waflog", only flagged) the
	// request, "" when none did. Visitor is the address Cloudflare forwarded,
	// or ClientIP. See haproxycfg.EnsureLayerMarks.
	Layer   string
	Visitor string
	Marked  bool // the line was written while layer logging was on
}

// Filter narrows Read's results. A zero Date means no date filtering; an
// empty Keyword means no text filtering.
type Filter struct {
	Date    time.Time
	Keyword string
	Limit   int
	Host    string    // normalised host; "" means every host
	Since   time.Time // drop older lines; zero means no bound
}

// DefaultLimit caps how many matching lines Read returns, so a busy log
// file can't make one page load pull megabytes into memory.
const DefaultLimit = 500

// acceptDateRE matches HAProxy's own bracketed accept-date field, e.g.
// "[25/Sep/2026:16:20:15.123]" — more reliable for filtering than the
// syslog-added prefix, which some rsyslog configs emit without a year.
var acceptDateRE = regexp.MustCompile(`\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})`)

var month = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March, "Apr": time.April,
	"May": time.May, "Jun": time.June, "Jul": time.July, "Aug": time.August,
	"Sep": time.September, "Oct": time.October, "Nov": time.November, "Dec": time.December,
}

// statusRE matches the HTTP status code field in HAProxy's httplog format
// ("... status_code bytes_read ..."), which always follows the timers.
var statusRE = regexp.MustCompile(`\s(\d{3})\s\d+\s`)

// httplogRE matches a full HAProxy httplog line, e.g.:
//
//	::ffff:3.111.138.44:39516 [26/Sep/2026:08:21:10.602] https_in~ https_oms/node02 0/0/3/13/16 200 1045 - - --NI 3/2/0/0/0 0/0 {oms.cni.net.id} "HEAD / HTTP/1.1"
//
// The client address itself may contain colons (IPv6, or an IPv6-mapped
// IPv4 like "::ffff:3.111.138.44"), so it's matched with a character class
// restricted to hex digits, dots and colons rather than a generic ".+" —
// that lets the match start anywhere in the line (no "^" anchor), skipping
// past whatever syslog prefix (host, timestamp, program[pid]:) precedes the
// httplog fields, since that prefix's letters fall outside the class. The
// captured-header block ("{...}") is optional — internal routes like
// haproxy_gui/local emit none.
var httplogRE = regexp.MustCompile(
	`([0-9a-fA-F.:]+):(\d+)\s+\[[^\]]+\]\s+(\S+)\s+(\S+)/(\S+)\s+` +
		`(-?\d+)/(-?\d+)/(-?\d+)/(-?\d+)/(-?\d+)\s+` +
		`(\d{3})\s+(\d+)\s+\S+\s+\S+\s+(\S{4})\s+` +
		`\d+/\d+/\d+/\d+/\d+\s+\d+/\d+\s+` +
		// Response captures may follow; then the layer mark, which the server
		// writes before the request so that nothing a client sends can sit there.
		`(?:\{([^}]*)\}\s+)?(?:\{[^}]*\}\s+)?(?:gui=([a-z-]+)/(\S+)\s+)?"(\S+)(?:\s+(\S+))?[^"]*(?:"|$)`,
)

// acceptTime is the request's accept date, zero for any other line.
func acceptTime(raw string) time.Time {
	m := acceptDateRE.FindStringSubmatch(raw)
	if m == nil {
		return time.Time{}
	}
	mon, ok := month[m[2]]
	if !ok {
		return time.Time{}
	}
	day, _ := strconv.Atoi(m[1])
	year, _ := strconv.Atoi(m[3])
	hour, _ := strconv.Atoi(m[4])
	min, _ := strconv.Atoi(m[5])
	sec, _ := strconv.Atoi(m[6])
	return time.Date(year, mon, day, hour, min, sec, 0, time.Local)
}

func parseLine(raw string) Line {
	l := Line{Raw: raw, Time: acceptTime(raw)}
	m := matchHTTPLog(raw)
	if m == nil {
		if s := statusRE.FindStringSubmatch(raw); s != nil {
			l.StatusCode, _ = strconv.Atoi(s[1])
		}
	} else {
		l.StatusCode, _ = strconv.Atoi(m[11])
		l.ClientIP = CanonicalIP(m[1])
		l.Frontend = m[3]
		l.Backend = m[4]
		l.Server = m[5]
		l.Tq, _ = strconv.Atoi(m[6])
		l.Tw, _ = strconv.Atoi(m[7])
		l.Tc, _ = strconv.Atoi(m[8])
		l.Tr, _ = strconv.Atoi(m[9])
		l.Tt, _ = strconv.Atoi(m[10])
		l.Bytes, _ = strconv.ParseInt(m[12], 10, 64)
		l.Termination = m[13]
		h := splitHeaders(m[14])
		l.Host, l.UserAgent, l.AcceptLanguage, l.HeaderHash = h[0], h[1], h[2], h[3]
		l.Visitor = l.ClientIP
		l.Marked = m[15] != ""
		if m[15] != "-" {
			l.Layer = m[15]
		}
		if m[16] != "" && m[16] != "-" {
			l.Visitor = CanonicalIP(m[16])
		}
		l.Method = m[17]
		l.Target = m[18]
		l.Path = normalizePath(m[18])
	}
	return l
}

// httplogAtRE is httplogRE held to where it starts. An unanchored search tries
// every position of the syslog prefix and costs many times the match itself.
var httplogAtRE = regexp.MustCompile("^(?:" + httplogRE.String() + ")")

// matchHTTPLog applies httplogRE, first at the word before the accept date,
// which is the client address on every ordinary line.
func matchHTTPLog(raw string) []string {
	if i := strings.Index(raw, " ["); i > 0 {
		start := strings.LastIndexByte(raw[:i], ' ') + 1
		if m := splitHTTPLog(raw[start:]); m != nil {
			return m
		}
		if m := httplogAtRE.FindStringSubmatch(raw[start:]); m != nil {
			return m
		}
	}
	return httplogRE.FindStringSubmatch(raw)
}

// CanonicalIP writes an IPv4-mapped IPv6 address ("::ffff:18.141.238.237",
// which HAProxy logs when it listens on a dual-stack socket) as plain IPv4
// ("18.141.238.237"), so one client has one key in risk scores, events and
// lookups. Anything that is not an IP address is returned unchanged.
func CanonicalIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	return a.Unmap().String()
}

// maxUserAgent bounds the stored User-Agent; clients control its length.
const maxUserAgent = 256

// splitHeaders splits a captured-header block into its first four "|"
// separated values (Host, User-Agent, Accept-Language, header hash); missing
// values are empty. HAProxy writes "{", "|" and "}" inside a value as #7B, #7C
// and #7D, so a client cannot move the separators; values are decoded here.
func splitHeaders(block string) [4]string {
	var out [4]string
	for i, part := range strings.SplitN(block, "|", 5) {
		if i == 4 {
			break
		}
		out[i] = strings.TrimSpace(unescapeCapture(part))
	}
	if len(out[1]) > maxUserAgent {
		out[1] = strings.ToValidUTF8(out[1][:maxUserAgent], "")
	}
	return out
}

// unescapeCapture decodes HAProxy's #XX escapes (two hex digits) in a
// captured header value.
func unescapeCapture(s string) string {
	if !strings.Contains(s, "#") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// normalizePath reduces a request-line target to just its path, stripping
// the query string and, for absolute-form targets (HTTP/2 sends the full
// "https://host:port/path"), the scheme and authority as well.
func normalizePath(target string) string {
	// The query goes first: it may hold a URL of its own, token and all.
	target, _, _ = strings.Cut(target, "?")
	if i := strings.Index(target, "://"); i >= 0 && !strings.HasPrefix(target, "/") {
		if j := strings.IndexByte(target[i+3:], '/'); j >= 0 {
			target = target[i+3+j:]
		} else {
			target = "/"
		}
	}
	return target
}

// Read scans path and returns up to filter.Limit matching lines, most
// recent first. It always reads the whole file sequentially (no reverse
// seeking), so it's best suited to a single day's active log rather than a
// large multi-year archive — the UI only ever asks for one day at a time.
func Read(path string, filter Filter) ([]Line, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	limit := filter.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	keyword := strings.ToLower(strings.TrimSpace(filter.Keyword))
	wantDate := !filter.Date.IsZero()

	// Only the lines that are returned get parsed: parsing costs far more than
	// reading, and a day's log holds many times the limit. A host filter has to
	// parse to know the host.
	var window []Line
	var raws []string
	var lastTime time.Time
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		raw := sc.Text()
		if !filter.Since.IsZero() {
			// HAProxy's own messages carry no accept date: they belong to
			// the time of the request logged before them.
			if t := acceptTime(raw); !t.IsZero() {
				lastTime = t
			}
			if lastTime.Before(filter.Since) {
				continue
			}
		}
		if keyword != "" && !strings.Contains(strings.ToLower(raw), keyword) {
			continue
		}
		if wantDate {
			if t := acceptTime(raw); t.IsZero() || !sameDay(t, filter.Date) {
				continue
			}
		}
		if filter.Host == "" {
			raws = append(raws, raw)
			if len(raws) > limit {
				raws = raws[1:]
			}
			continue
		}
		l := parseLine(raw)
		if NormalizeHost(l.Host) != filter.Host {
			continue
		}
		window = append(window, l)
		if len(window) > limit {
			window = window[1:]
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if filter.Host == "" {
		window = make([]Line, len(raws))
		for i, raw := range raws {
			window[i] = parseLine(raw)
		}
	}
	reverse(window)
	return window, nil
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

func reverse(lines []Line) {
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
}

// TailRecent returns the HTTP request lines among the last n lines of path,
// oldest first, for dashboards that aggregate recent traffic. Non-request
// lines (startup or admin messages) are dropped, since they carry no client,
// status or timers.
func TailRecent(path string, n int) ([]Line, error) {
	newestFirst, err := Read(path, Filter{Limit: n})
	if err != nil {
		return nil, err
	}
	out := make([]Line, 0, len(newestFirst))
	for i := len(newestFirst) - 1; i >= 0; i-- {
		if newestFirst[i].ClientIP != "" {
			out = append(out, newestFirst[i])
		}
	}
	return out, nil
}

// Scan calls fn for every line of path, oldest first, without keeping them.
// Once a request older than since has been passed on, later lines older than
// since are skipped without the cost of parsing them.
func Scan(path string, since time.Time, fn func(Line)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	older := false
	for sc.Scan() {
		raw := sc.Text()
		if older {
			if t := acceptTime(raw); !t.IsZero() && t.Before(since) {
				continue
			}
		}
		l := parseLine(raw)
		older = older || (l.ClientIP != "" && !l.Time.IsZero() && l.Time.Before(since))
		fn(l)
	}
	return sc.Err()
}

// Parse parses one log line.
func Parse(raw string) Line { return parseLine(raw) }
