package web

import (
	"reflect"
	"strings"
	"testing"

	"haproxy-gui/internal/store"
)

func TestNavFor_PerRole(t *testing.T) {
	all := strings.Fields("dashboard security traffic logs domains pools cache nodes certs acl queue secops blocked geo bots challenge ask config error_pages fleet integrations vpn users audit settings guide")
	needs := map[string]store.Capability{
		"security": store.CapViewSecurity, "logs": store.CapViewLogs, "queue": store.CapViewQueue,
		"secops": store.CapViewSecurity, "blocked": store.CapViewSecurity, "geo": store.CapViewSecurity, "bots": store.CapViewSecurity, "challenge": store.CapViewSecurity, "ask": store.CapViewSecurity,
		"config": store.CapManageConfig, "error_pages": store.CapManageConfig, "fleet": store.CapViewSecurity,
		"integrations": store.CapManageSettings, "vpn": store.CapManageUsers, "users": store.CapManageUsers, "audit": store.CapViewAudit,
		"settings": store.CapManageSettings,
	}
	for _, role := range []store.Role{store.RoleSuperAdmin, store.RolePlatformAdmin, store.RoleNOCOperator, store.RoleSOCAnalyst, store.RoleSRE, store.RoleSecurityAdmin, store.RoleAuditor, store.RoleViewer} {
		var want, got []string
		for _, k := range all {
			if c, ok := needs[k]; !ok || role.Can(c) {
				want = append(want, k)
			}
		}
		for _, g := range NavFor(role) {
			if len(g.Items) == 0 {
				t.Errorf("%s: empty group %s", role, g.LabelKey)
			}
			for _, it := range g.Items {
				got = append(got, it.Key)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", role, got, want)
		}
	}
}

func TestNavKey(t *testing.T) {
	for in, want := range map[string]string{"waf": "secops", "policy": "secops", "incidents": "secops", "alerts": "secops", "audit": "audit"} {
		if got := NavKey(in); got != want {
			t.Errorf("NavKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCrumbs(t *testing.T) {
	for in, want := range map[string][]string{"waf": {"nav_secops", "nav_waf"}, "pools": {"nav_pools"}, "policy": {"nav_secops", "nav_autorules"}, "": nil} {
		if got := Crumbs(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Crumbs(%q) = %v, want %v", in, got, want)
		}
	}
}
