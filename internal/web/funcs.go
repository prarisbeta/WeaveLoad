package web

import (
	"html/template"
	"strings"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/i18n"
	"haproxy-gui/internal/sysinfo"
)

// TemplateFuncs is the one FuncMap every page template is parsed with, shared
// by the server and the real-template tests so the two cannot drift apart.
func TemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"upper": strings.ToUpper,
		"bytes": formatSize,
		"t":     i18n.T,
		"asset": assetURL,
		"list":  func(v ...string) []string { return v },
		"mulf":  func(a, b float64) float64 { return a * b },
		// ip writes an IPv4-mapped address ("::ffff:1.2.3.4", kept as stored
		// for exact-key operations like reverting a block) as plain IPv4.
		"ip": haproxylog.CanonicalIP,
		// failed tells a one-shot notice that reports an error ("Gagal: ...")
		// from a success message, so the page can colour it red, not green.
		"failed": func(s string) bool { return strings.HasPrefix(s, "Gagal") },
		// Human labels for stored codes; see labels.go.
		"statusLabel": statusLabel, "sevLabel": severityLabel, "ruleLabel": ruleLabel,
		"riskLabel": riskLabel, "actionLabel": actionLabel, "srvState": srvState, "sourceLabel": sourceLabel,
		"modeLabel": modeLabel, "age": ageLabel, "ttlLabel": ttlLabel,
		"chartView":   chartView,
		"flag":        flagImg,
		"num":         formatNum,
		"blockStatus": blockStatusLabel, "blockStatusClass": blockStatusClass,
	}
}

// formatSize renders a byte count from any integer type. Sizes come from
// different sources (os.FileInfo.Size is int64, memory and disk counters are
// uint64); a template function that takes only one of them fails the whole
// page the first time the other shows up.
func formatSize(v any) string {
	switch n := v.(type) {
	case uint64:
		return sysinfo.FormatBytes(n)
	case uint:
		return sysinfo.FormatBytes(uint64(n))
	case uint32:
		return sysinfo.FormatBytes(uint64(n))
	case int64:
		return sysinfo.FormatBytes(clampNonNegative(n))
	case int:
		return sysinfo.FormatBytes(clampNonNegative(int64(n)))
	case int32:
		return sysinfo.FormatBytes(clampNonNegative(int64(n)))
	}
	return "-"
}

func clampNonNegative(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}
