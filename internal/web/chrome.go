package web

import (
	"net/http"
	"net/url"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
)

// Chrome carries the data every authenticated page needs to render the
// shared header, side navigation and user menu. Handlers embed it
// anonymously in their own template data struct, which promotes User,
// CSRFToken and Active as top-level template fields (so templates write
// .CSRFToken, not .Chrome.CSRFToken).
type Chrome struct {
	User      store.User
	CSRFToken string
	// Active is the nav key of the current page ("dashboard", "config",
	// "certs", "acl", "audit", "users"), used to highlight it in chrome_nav.
	Active   string
	Language string
	// Status feeds the header badge and bell; zero when no probe is set.
	Header ChromeStatus
	// Nav is the menu for this role, Current the item to light.
	Nav     []NavGroup
	Current string
	Crumbs  []string
	Version string
	// Sites feeds the domain picker. Scope stays empty, and the picker says
	// "all domains", unless the page filters (see WithScope).
	Sites    []string
	SitesErr bool
	Scope    Scope
	Scoped   bool
	RangeOff bool       // the page ignores the range right now (a date is chosen)
	Keep     url.Values // parameters domain and range links carry along
	Ranges7  bool       // the page also offers 7 days
	Server   HealthCard
}

// NewChrome builds Chrome for the current request. Call once per handler,
// after auth.RequireAuth has attached the user/session to the context.
func NewChrome(r *http.Request, active string) Chrome {
	u, _ := auth.UserFromContext(r.Context())
	sess, _ := auth.SessionFromContext(r.Context())
	lang := u.Language
	if lang == "" {
		if c, err := r.Cookie("gateway_lang"); err == nil && c.Value != "" {
			lang = c.Value
		}
	}
	if lang == "" {
		al := r.Header.Get("Accept-Language")
		if len(al) >= 2 {
			prefix := al[0:2]
			if prefix == "id" || prefix == "en" || prefix == "zh" || prefix == "ja" {
				lang = prefix
			} else {
				lang = "id"
			}
		} else {
			lang = "id" // default
		}
	}
	var status ChromeStatus
	if p := currentChromeProbe(); p != nil {
		status = p(r)
	}
	sh := currentShell()
	var sites []string
	var sitesErr error
	if sh.Sites != nil {
		sites, sitesErr = sh.Sites()
	}
	card := HealthCard{Host: sh.Host}
	if sh.Health != nil {
		pts, readable := sh.Health()
		card = healthCard(sh.Host, pts, readable)
	}
	return Chrome{Server: card, Sites: sites, SitesErr: sitesErr != nil, Scope: Scope{Range: "24h"}, User: u, CSRFToken: sess.CSRFToken, Active: active, Language: lang, Header: status,
		Nav: NavFor(u.Role), Current: NavKey(active), Crumbs: Crumbs(active), Version: sh.Version}
}
