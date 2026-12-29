package web

import (
	"html/template"
	"strings"
)

// flagCodes are the codes flagImg draws: the ISO list plus Kosovo, which GeoIP
// reports although ISO has not assigned it.
var flagCodes = func() map[string]bool {
	m := map[string]bool{"XK": true}
	for _, c := range isoCountries {
		m[c.Code] = true
	}
	return m
}()

// flagImg is the flag beside a country code. The code stays as text next to it,
// so the image is decoration and has an empty alt.
func flagImg(code string) template.HTML {
	if !flagCodes[code] {
		return ""
	}
	return template.HTML(`<img class="flag" src="/static/flags/` + strings.ToLower(code) +
		`.svg" alt="" width="16" height="12" loading="lazy">`)
}
