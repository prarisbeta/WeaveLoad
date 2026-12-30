package web

import (
	"html/template"

	"haproxy-gui/internal/store"
)

// NavItem is one menu link. A zero Cap means every role; Scoped pages filter
// by the chosen domain and time range.
type NavItem struct {
	Key, Href, LabelKey string
	Icon                template.HTML
	Cap                 store.Capability
	Scoped              bool
}

// NavGroup is a titled block of menu links.
type NavGroup struct {
	LabelKey string
	Items    []NavItem
}

// navGroups is the one list behind the sidebar and the breadcrumbs. It only
// decides what is shown; routes keep their own permission checks.
var navGroups = []NavGroup{
	{LabelKey: "nav_grp_pantau", Items: []NavItem{
		{Key: "dashboard", Href: "/", LabelKey: "nav_dashboard", Icon: `<path d="M3 12h4l2-8 4 16 2-8h6"/>`},
		{Key: "security", Href: "/security", LabelKey: "nav_attacks", Icon: `<path d="M12 3l9 16H3zM12 10v4M12 17h.01"/>`, Cap: store.CapViewSecurity},
		{Key: "traffic", Href: "/traffic", LabelKey: "nav_traffic", Icon: `<path d="M18 20V10M12 20V4M6 20v-6"/>`, Scoped: true},
		{Key: "logs", Href: "/logs", LabelKey: "nav_logs", Icon: `<path d="M4 4h16v16H4zM8 9h8M8 13h8M8 17h4"/>`, Cap: store.CapViewLogs, Scoped: true},
	}},
	{LabelKey: "nav_grp_situs", Items: []NavItem{
		{Key: "domains", Href: "/domains", LabelKey: "nav_domains", Icon: `<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>`},
		{Key: "pools", Href: "/pools", LabelKey: "nav_pools", Icon: `<rect x="3" y="4" width="18" height="5" rx="1.5"/><rect x="3" y="15" width="18" height="5" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01"/>`},
		{Key: "cache", Href: "/cache", LabelKey: "nav_cache", Icon: `<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>`},
		{Key: "nodes", Href: "/nodes", LabelKey: "nav_nodes", Icon: `<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5L6.5 17M12 11.5l5.5 5.5"/>`},
		{Key: "certs", Href: "/certs", LabelKey: "nav_certs", Icon: `<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/>`},
		{Key: "acl", Href: "/acl", LabelKey: "nav_acl", Icon: `<path d="M4 6h16M4 12h10M4 18h16"/>`},
		{Key: "queue", Href: "/queue", LabelKey: "nav_queue", Icon: `<rect x="3" y="10" width="18" height="4" rx="1"/><rect x="3" y="16" width="12" height="4" rx="1"/><path d="M7 6h10"/>`, Cap: store.CapViewQueue},
	}},
	{LabelKey: "nav_grp_keamanan", Items: []NavItem{
		{Key: "secops", Href: "/secops", LabelKey: "nav_secops", Icon: `<path d="M12 3l7 3v6c0 4.5-3 8-7 9-4-1-7-4.5-7-9V6z"/>`, Cap: store.CapViewSecurity},
		{Key: "blocked", Href: "/security/blocked", LabelKey: "nav_blocked", Icon: `<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>`, Cap: store.CapViewSecurity},
		{Key: "geo", Href: "/security/geo", LabelKey: "nav_geo", Icon: `<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18"/>`, Cap: store.CapViewSecurity},
		{Key: "bots", Href: "/security/bots", LabelKey: "nav_bots", Icon: `<rect x="4" y="8" width="16" height="11" rx="2"/><path d="M12 4v4M9 13h.01M15 13h.01"/>`, Cap: store.CapViewSecurity},
		{Key: "challenge", Href: "/security/challenge", LabelKey: "nav_challenge", Icon: `<path d="M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6z"/><path d="M8.500 12l2.500 2.500 4.500-5"/>`, Cap: store.CapViewSecurity},
		{Key: "ask", Href: "/ask", LabelKey: "nav_ask", Icon: `<path d="M21 12a8 8 0 01-11.6 7.1L4 20l1-4.6A8 8 0 1121 12z"/>`, Cap: store.CapViewSecurity},
	}},
	{LabelKey: "nav_grp_sistem", Items: []NavItem{
		{Key: "config", Href: "/config", LabelKey: "nav_config", Icon: `<path d="M4 4h16v6H4zM4 14h10v6H4z"/>`, Cap: store.CapManageConfig},
		{Key: "error_pages", Href: "/config/error-pages", LabelKey: "nav_errorpages", Icon: `<circle cx="12" cy="12" r="9"/><path d="M12 7v6M12 16.5h.01"/>`, Cap: store.CapManageConfig},
		{Key: "fleet", Href: "/fleet", LabelKey: "nav_fleet", Icon: `<rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 7h.01M7 17h.01"/>`, Cap: store.CapViewSecurity},
		{Key: "integrations", Href: "/ai-integrations", LabelKey: "nav_integrations", Icon: `<path d="M8 6l-5 6 5 6M16 6l5 6-5 6"/>`, Cap: store.CapManageSettings},
		{Key: "vpn", Href: "/vpn", LabelKey: "nav_vpn", Icon: `<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>`, Cap: store.CapManageUsers},
		{Key: "users", Href: "/users", LabelKey: "nav_users", Icon: `<circle cx="9" cy="8" r="3.2"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 8.2c1.4.3 2.5 1.6 2.5 3.1M16.5 14c2 .4 3.5 2 3.5 4"/>`, Cap: store.CapManageUsers},
		{Key: "audit", Href: "/audit", LabelKey: "nav_audit", Icon: `<path d="M6 3h9l3 3v15H6zM9 11h6M9 15h6"/>`, Cap: store.CapViewAudit},
		{Key: "settings", Href: "/settings", LabelKey: "nav_settings", Icon: `<circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/>`, Cap: store.CapManageSettings},
		{Key: "guide", Href: "/guide", LabelKey: "nav_guide", Icon: `<path d="M5 4h14v16H5zM9 8h6M9 12h6"/>`},
	}},
}

// secopsChildren are reached through the Pusat Keamanan tabs, not the sidebar.
var secopsChildren = map[string]string{"waf": "nav_waf", "policy": "nav_autorules", "incidents": "nav_incidents", "alerts": ""}

// NavFor returns the menu a role may see, without empty groups.
func NavFor(role store.Role) []NavGroup {
	var out []NavGroup
	for _, g := range navGroups {
		var items []NavItem
		for _, it := range g.Items {
			if it.Cap == "" || role.Can(it.Cap) {
				items = append(items, it)
			}
		}
		if len(items) > 0 {
			out = append(out, NavGroup{LabelKey: g.LabelKey, Items: items})
		}
	}
	return out
}

// NavKey is the menu item to light for a page's active key.
func NavKey(active string) string {
	if _, ok := secopsChildren[active]; ok {
		return "secops"
	}
	return active
}

// Crumbs returns the label keys of a page, parent first.
func Crumbs(active string) []string {
	if label, ok := secopsChildren[active]; ok {
		if label == "" {
			return []string{"nav_secops"}
		}
		return []string{"nav_secops", label}
	}
	for _, g := range navGroups {
		for _, it := range g.Items {
			if it.Key == active {
				return []string{it.LabelKey}
			}
		}
	}
	return nil
}
