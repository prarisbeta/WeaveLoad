package main

import (
	"html/template"
	"strings"
	"testing"

	"haproxy-gui/internal/store"
	"haproxy-gui/internal/traffic"
	"haproxy-gui/internal/web"
)

func TestTrafficSourceIPsNeedViewSecurity(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(role store.Role) string {
		var b strings.Builder
		data := map[string]any{"Language": "id", "User": store.User{Role: role},
			"Summary": traffic.Summary{TopSources: []traffic.ItemStat{{Name: "192.0.2.7", Count: 3}}}}
		if err := tpl.ExecuteTemplate(&b, "traffic_content", data); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	allowed, denied := 0, 0
	for _, role := range []store.Role{store.RoleSuperAdmin, store.RoleSecurityAdmin, store.RoleNOCOperator, store.RoleViewer} {
		got := render(role)
		if role.Can(store.CapViewSecurity) {
			allowed++
			if !strings.Contains(got, "192.0.2.7") {
				t.Errorf("%s must see source IPs", role)
			}
			continue
		}
		denied++
		if strings.Contains(got, "192.0.2.7") || strings.Contains(got, "IP asal terbanyak") {
			t.Errorf("%s must not see source IPs", role)
		}
	}
	if allowed == 0 || denied == 0 {
		t.Fatalf("roles: %d allowed, %d denied", allowed, denied)
	}
}
