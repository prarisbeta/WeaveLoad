package web

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/store"
)

// SearchHandler sends the header search box to the page that answers it.
// Every target is a fixed local path with the input escaped, so it can never
// redirect off this server.
type SearchHandler struct {
	Sites func() ([]string, error)
}

func (h *SearchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, h.target(r), http.StatusSeeOther)
}

func (h *SearchHandler) target(r *http.Request) string {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		return "/logs"
	}
	u, _ := auth.UserFromContext(r.Context())
	// A zone ("fe80::1%x") is free text, so such input is not an address here.
	if a, err := netip.ParseAddr(q); err == nil && a.Zone() == "" && u.Role.Can(store.CapViewSecurity) {
		return "/security/ip/" + a.Unmap().String()
	}
	if h.Sites != nil {
		if sites, err := h.Sites(); err == nil && slices.Contains(sites, haproxylog.NormalizeHost(q)) {
			return "/traffic?" + url.Values{"site": {haproxylog.NormalizeHost(q)}}.Encode()
		}
	}
	return "/logs?" + url.Values{"q": {q}}.Encode()
}
