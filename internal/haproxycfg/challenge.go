package haproxycfg

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"
)

// Markers and files of the browser check in public frontends.
const (
	ChallengeBegin = "# haproxy-gui:challenge begin"
	ChallengeEnd   = "# haproxy-gui:challenge end"

	// Host names in check and watch mode, and path prefixes never checked.
	ChallengeOnFile     = "/etc/haproxy/maps/challenge_on.lst"
	ChallengeLogFile    = "/etc/haproxy/maps/challenge_log.lst"
	ChallengeExemptFile = "/etc/haproxy/maps/challenge_exempt.lst"
	ChallengePage       = "/etc/haproxy/challenge.html"
)

var challengeSecret = regexp.MustCompile(`str\(([0-9a-f]{32})\),concat`)

// challengeLines is the fenced block. The seed is a hash of the secret, the
// visitor, the host and the day; the gui_pow cookie must hold a number that,
// hashed with the seed, starts with four zeros.
func challengeLines(secret string, on, watch bool, searchUA []string) []string {
	out := []string{ChallengeBegin,
		"acl gui_ch_cf src " + CloudflareCIDRs,
		"http-request set-var(txn.gui_ch_ip) src if !gui_ch_cf",
		"http-request set-var(txn.gui_ch_ip) req.hdr_ip(CF-Connecting-IP) if gui_ch_cf",
		"http-request set-var(txn.gui_ch_host) req.hdr(host),lower,field(1,:),rtrim(.)",
		"http-request set-var(txn.gui_ch_day) date(),div(86400)",
		"http-request set-var(txn.gui_ch_seed) str(" + secret + "),concat(|,txn.gui_ch_ip),concat(|,txn.gui_ch_host),concat(|,txn.gui_ch_day),sha2(256),hex",
		"http-request set-var(txn.gui_ch_n) req.cook(gui_pow)",
		"http-request set-var(txn.gui_ch_proof) var(txn.gui_ch_seed),concat(.,txn.gui_ch_n),sha2(256),hex if { var(txn.gui_ch_n) -m found }",
		"acl gui_ch_ok var(txn.gui_ch_proof) -m beg 0000",
		// path_beg reads the raw path, so "/api/../login" would pass as /api/
		// while the backend serves /login. Dot segments are never exempt.
		"acl gui_ch_path path_beg /.well-known/acme-challenge/",
		"acl gui_ch_path path_beg -f " + ChallengeExemptFile,
		"acl gui_ch_dots path,url_dec -m sub /..",
		"http-request set-var(txn.gui_ch_skip) bool(true) if gui_ch_path !gui_ch_dots",
		"acl gui_ch_free var(txn.gui_ch_skip) -m bool",
		"acl gui_ch_free var(txn.gui_ch_ip) -m ip -f " + allowlistFile,
	}
	if len(searchUA) > 0 {
		out = append(out, "acl gui_ch_free req.fhdr(user-agent) -i -m sub "+strings.Join(searchUA, " "))
	}
	if on {
		const unmet = " if gui_ch_on !gui_ch_ok !gui_ch_free"
		out = append(out,
			"acl gui_ch_on var(txn.gui_ch_host) -m str -i -f "+ChallengeOnFile,
			// Browsers only offer the hash function over HTTPS.
			"http-request redirect scheme https code 302 if gui_ch_on !gui_ch_free !{ ssl_fc } !gui_ch_cf",
			// Cloudflare may reach us over HTTP while the visitor is on HTTPS;
			// redirecting then would loop forever.
			"http-request redirect scheme https code 302 if gui_ch_on !gui_ch_free !{ ssl_fc } gui_ch_cf !{ req.hdr(X-Forwarded-Proto) -m str -i https }",
			"http-request set-var(txn.gui_layer) str(challenge)"+unmet,
			"http-request return status 403 content-type \"text/html; charset=utf-8\" hdr Cache-Control no-store lf-file "+ChallengePage+unmet)
	}
	if watch {
		out = append(out,
			"acl gui_ch_watch var(txn.gui_ch_host) -m str -i -f "+ChallengeLogFile,
			"http-request set-var(txn.gui_layer) str(challengelog) if gui_ch_watch !gui_ch_ok !gui_ch_free")
	}
	return append(out, ChallengeEnd)
}

// SetChallengeBlock puts the check into every named frontend that speaks HTTP.
// With neither on nor watch it removes it. searchUA are never checked.
func SetChallengeBlock(content string, frontends []string, on, watch bool, searchUA []string) (string, error) {
	lines := stripFenced(strings.Split(content, "\n"), ChallengeBegin, ChallengeEnd)
	if !on && !watch {
		return strings.Join(lines, "\n"), nil
	}
	var secret string
	if m := challengeSecret.FindStringSubmatch(content); m != nil {
		secret = m[1]
	} else {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return content, err
		}
		secret = hex.EncodeToString(b)
	}
	return insertFenced(content, lines, frontends, challengeLines(secret, on, watch, searchUA), BlocklistEnd, GeoEnd, CrawlerEnd)
}

// ChallengeRules reports what the block in the config does.
func ChallengeRules(content string) (on, watch bool) {
	in := false
	for _, l := range strings.Split(content, "\n") {
		switch {
		case strings.Contains(l, ChallengeBegin):
			in = true
		case strings.Contains(l, ChallengeEnd):
			in = false
		case strings.HasPrefix(strings.TrimSpace(l), "#"):
		case in && strings.Contains(l, "http-request return"):
			on = true
		case in && strings.Contains(l, "str(challengelog)"):
			watch = true
		}
	}
	return on, watch
}

// ChallengeMissing names the HTTP frontends that lack a rule the lists call for.
func ChallengeMissing(content string, frontends []string, on, watch bool) []string {
	return missingIn(content, frontends, func(section string) bool {
		o, w := ChallengeRules(section)
		return (!on || o) && (!watch || w)
	})
}
