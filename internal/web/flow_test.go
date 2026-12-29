package web

import (
	"slices"
	"testing"

	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/store"
)

type netGeo struct{}

func (netGeo) Lookup(string) geoip.Info { return geoip.Info{ASN: 13335, ASOrg: "Cloudflare"} }

func TestLiveNetworkAndLayer(t *testing.T) {
	line := func(layer, path string) string {
		return liveLine("192.0.2.1", "<NOSRV>", layer, "-", "a.id", path, 403)
	}
	h := &TrafficLive{LogPath: liveLog(t, line("waf", "/1"), line("lim", "/2"), line("waflog", "/3")), Geo: netGeo{}}
	r, _ := liveGet(t, h, store.RoleSuperAdmin, "layer=waf")
	if len(r.Serangan) != 2 || r.Serangan[0].Path != "/3" || r.Serangan[1].Path != "/1" || len(r.Baris) != 3 {
		t.Fatalf("%+v", r)
	}
	if got := r.Serangan[0].Jaringan; got != "AS13335 Cloudflare" {
		t.Errorf("jaringan = %q", got)
	}
}

func TestFlowCurves(t *testing.T) {
	want := []string{"M25.0 0C25.0 22 50 14 50 36", "M75.0 0C75.0 22 50 14 50 36"}
	if got := flowCurves(2); !slices.Equal(got, want) {
		t.Errorf("flowCurves(2) = %q", got)
	}
	if got := flowCurves(0); len(got) != 0 {
		t.Errorf("flowCurves(0) = %q", got)
	}
}
