package haproxylog

import "strings"

// splitHTTPLog is httplogRE written out by hand for a line that starts at the
// client address and uses single spaces, which is what HAProxy writes. The
// regexp costs some ten times more and a day's log has many lines. It returns
// nil for anything else, and the caller then asks the regexp. The result has
// the regexp's group numbers.
func splitHTTPLog(s string) []string {
	if strings.ContainsAny(s, "\t\r\n\f") {
		return nil
	}
	m := make([]string, 19)
	ok := true
	next := func() string { // the text up to the next space, which must exist
		word, rest, found := strings.Cut(s, " ")
		ok = ok && found && word != ""
		s = rest
		return word
	}

	client := next()
	colon := strings.LastIndexByte(client, ':')
	if colon < 1 || !isAddress(client[:colon]) || !isDigits(client[colon+1:]) {
		return nil
	}
	m[1], m[2] = client[:colon], client[colon+1:]

	if !strings.HasPrefix(s, "[") {
		return nil
	}
	end := strings.IndexByte(s, ']')
	if end < 2 || !strings.HasPrefix(s[end+1:], " ") {
		return nil
	}
	s = s[end+2:]

	m[3] = next()
	server := next()
	slash := strings.LastIndexByte(server, '/')
	if slash < 1 || slash == len(server)-1 {
		return nil
	}
	m[4], m[5] = server[:slash], server[slash+1:]

	timers := strings.Split(next(), "/")
	if len(timers) != 5 {
		return nil
	}
	for i, t := range timers {
		if !isDigits(strings.TrimPrefix(t, "-")) {
			return nil
		}
		m[6+i] = t
	}
	m[11], m[12] = next(), next()
	if len(m[11]) != 3 || !isDigits(m[11]) || !isDigits(m[12]) {
		return nil
	}
	next() // request cookie
	next() // response cookie
	m[13] = next()
	if len(m[13]) != 4 || !isASCII(m[13]) || !isCounters(next(), 5) || !isCounters(next(), 2) {
		return nil
	}

	for i := 0; i < 2 && strings.HasPrefix(s, "{"); i++ {
		end := strings.IndexByte(s, '}')
		if end < 0 || !strings.HasPrefix(s[end+1:], " ") {
			return nil
		}
		if i == 0 {
			m[14] = s[1:end]
		}
		s = s[end+2:]
	}
	if strings.HasPrefix(s, "gui=") {
		layer, ip, found := strings.Cut(next()[len("gui="):], "/")
		if !found || ip == "" || layer == "" || strings.Trim(layer, "abcdefghijklmnopqrstuvwxyz-") != "" {
			return nil
		}
		m[15], m[16] = layer, ip
	}

	if !ok || !strings.HasPrefix(s, `"`) {
		return nil
	}
	method, rest, found := strings.Cut(s[1:], " ")
	if method == "" || strings.HasPrefix(rest, " ") {
		return nil
	}
	m[17] = method
	if found {
		m[18], _, _ = strings.Cut(rest, " ")
	}
	return m
}

// isCounters reports n numbers separated by "/".
func isCounters(s string, n int) bool {
	parts := strings.Split(s, "/")
	for _, p := range parts {
		if !isDigits(p) {
			return false
		}
	}
	return len(parts) == n
}

func isDigits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

func isAddress(s string) bool { return strings.Trim(s, "0123456789abcdefABCDEF.:") == "" }

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
