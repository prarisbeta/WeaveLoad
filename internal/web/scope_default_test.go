package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestScopeDefaultsTo24Hours(t *testing.T) {
	s := ParseScope(httptest.NewRequest(http.MethodGet, "/traffic", nil), nil)
	if s.Range != "24h" || s.Window != 24*time.Hour || s.Step != 15*time.Minute || s.Link("/traffic") != "/traffic" {
		t.Errorf("default = %+v %s", s, s.Link("/traffic"))
	}
	one := ParseScope(httptest.NewRequest(http.MethodGet, "/traffic?range=1h", nil), nil)
	if one.Range != "1h" || one.Window != time.Hour || one.Step != time.Minute || one.Link("/traffic") != "/traffic?range=1h" {
		t.Errorf("1h = %+v %s", one, one.Link("/traffic"))
	}
}
