package haproxycfg

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

const geoCfg = `defaults
    mode http

frontend https_gui_in
    bind :9443
    default_backend gui

frontend http_in
    bind :80
    use_backend api if { path_beg /api }
    default_backend web

backend web
    balance roundrobin
    server a 10.0.0.2:80 check

backend api
    http-request set-header X-A 1
    server b 10.0.0.3:80 check

backend raw
    mode tcp
    server c 10.0.0.4:25

backend gui
    server g 127.0.0.1:9900
`

var (
	geoFront = []string{"http_in"}
	denyWeb  = GeoRule{ID: 1, Action: "deny", Match: "list", Pools: []string{"web"}, File: "/m/geo_1.lst"}
	logAll   = GeoRule{ID: 2, Action: "log", Match: "list", File: "/m/geo_2.lst"}
	restAll  = GeoRule{ID: 3, Action: "log", Match: "rest"}
)

func mustRules(t *testing.T, content string, rules ...GeoRule) string {
	t.Helper()
	out, err := SetGeoRules(content, geoFront, rules)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// section is the text from the header line to the next section.
func section(out, header string) string {
	var got []string
	in := false
	for _, l := range strings.Split(out, "\n") {
		if _, ok := sectionHeader(strings.TrimRight(l, "\r")); ok {
			in = strings.TrimSpace(l) == header
		}
		if in {
			got = append(got, l)
		}
	}
	return strings.Join(got, "\n")
}

func TestSetGeoRulesPlacement(t *testing.T) {
	out := mustRules(t, geoCfg, denyWeb, logAll)
	web := section(out, "backend web")
	if !strings.Contains(web, "deny_status 403") || !strings.Contains(web, "/m/geo_1.lst") {
		t.Errorf("web:\n%s", web)
	}
	front := section(out, "frontend http_in")
	if !strings.Contains(front, "/m/geo_2.lst") || strings.Contains(front, "geo_1") {
		t.Errorf("frontend:\n%s", front)
	}
	for _, h := range []string{"backend api", "backend raw", "backend gui", "frontend https_gui_in"} {
		if strings.Contains(section(out, h), GeoBegin) {
			t.Errorf("%s got a block", h)
		}
	}
}

func TestSetGeoRulesSeveralPools(t *testing.T) {
	r := denyWeb
	r.Pools = []string{"web", "api"}
	out := mustRules(t, geoCfg, r)
	api := section(out, "backend api")
	if !strings.Contains(section(out, "backend web"), GeoBegin) || !strings.Contains(api, GeoBegin) {
		t.Fatal(out)
	}
	if strings.Index(api, GeoEnd) > strings.Index(api, "set-header") {
		t.Errorf("block after the first http-request:\n%s", api)
	}
}

func TestSetGeoRulesOrder(t *testing.T) {
	d := denyWeb
	d.Pools = nil
	out := mustRules(t, geoCfg, d, logAll, restAll)
	rest, list, deny := strings.Index(out, "# geo rule 3"), strings.Index(out, "# geo rule 2"), strings.Index(out, "# geo rule 1")
	if rest < 0 || rest > list || list > deny {
		t.Errorf("order rest=%d list=%d deny=%d", rest, list, deny)
	}
}

func TestSetGeoRulesRest(t *testing.T) {
	out := mustRules(t, geoCfg, restAll)
	for _, want := range []string{
		"set-var(txn.gui_layer) str(geolog) if !gui_geo_cf !{ src -f " + allowlistFile + " } " + notACME,
		"set-var(txn.gui_layer) str(geolog) if gui_geo_cf !{ req.hdr_ip(CF-Connecting-IP) -f " + allowlistFile + " } " + notACME,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, bad := range []GeoRule{{ID: 1, Action: "deny", Match: "rest"}, {ID: 1, Action: "drop", Match: "list"}, {ID: 1, Action: "log", Match: "some"}} {
		if _, err := SetGeoRules(geoCfg, geoFront, []GeoRule{bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestSetGeoRulesRemoveAll(t *testing.T) {
	for _, cfg := range []string{geoCfg, strings.ReplaceAll(geoCfg, "\n", "\r\n")} {
		on := mustRules(t, cfg, denyWeb, logAll)
		if mustRules(t, on, denyWeb, logAll) != on {
			t.Error("second apply changed the text")
		}
		if off := mustRules(t, on); off != cfg {
			t.Errorf("not restored:\n%q", off)
		}
	}
}

func TestSetGeoRulesMissingPool(t *testing.T) {
	for _, pools := range [][]string{{"gone"}, {"raw", "gui"}} {
		r := denyWeb
		r.Pools = pools
		if out := mustRules(t, geoCfg, r); out != geoCfg {
			t.Errorf("%v changed the config", pools)
		}
	}
}

func TestGeoPools(t *testing.T) {
	if got := GeoPools(geoCfg, geoFront); !reflect.DeepEqual(got, []string{"web", "api"}) {
		t.Errorf("pools %v", got)
	}
	if got := GeoPools(strings.Replace(geoCfg, "    mode http\n", "", 1), geoFront); len(got) != 0 {
		t.Errorf("tcp by default, got %v", got)
	}
	listen := "defaults\n    mode http\n\nlisten app\n    bind :81\n    server a 10.0.0.2:80\n\nbackend raw\n    mode tcp\n    server c 10.0.0.4:25\n"
	if got := GeoPools(listen, geoFront); !reflect.DeepEqual(got, []string{"app"}) {
		t.Errorf("listen %v", got)
	}
}

func TestGeoApplied(t *testing.T) {
	got := GeoApplied(mustRules(t, geoCfg, denyWeb, logAll))
	if want := map[int][]string{1: {"web"}, 2: {"http_in"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("applied %v", got)
	}
}

func TestGeoRulesBeforeCache(t *testing.T) {
	cached := mustCache(t, mustRules(t, geoCfg, denyWeb), "web", cacheSpec(func(s *CacheSpec) { s.Domains = nil }))
	for _, out := range []string{cached, mustRules(t, cached, denyWeb)} {
		web := section(out, "backend web")
		use := strings.Index(web, "cache-use")
		if use < 0 || strings.Index(web, GeoEnd) > use {
			t.Errorf("block not before cache-use:\n%s", web)
		}
	}

	limited, _, err := SetRateLimit(geoCfg, "web", RateLimitSpec{RPS: 10, Action: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	out := mustRules(t, limited, denyWeb)
	web := section(out, "backend web")
	if strings.Index(web, GeoEnd) > strings.Index(web, "stick-table") {
		t.Errorf("block landed in or after the rate limit block:\n%s", web)
	}
	p, _ := Parse(out).Pool("web")
	if p.RateLimit == nil {
		t.Fatal("rate limit lost")
	}
	without, err := RemoveRateLimit(out, "web")
	if err != nil || mustRules(t, without, denyWeb) != mustRules(t, geoCfg, denyWeb) {
		t.Errorf("rate limit removal broke the text: %v\n%s", err, without)
	}
}

func TestGeoRulesLayerMarks(t *testing.T) {
	marked, err := EnsureLayerMarks(mustRules(t, geoCfg, denyWeb), geoFront)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(section(marked, "backend web"), "\n")
	denies := 0
	for i, l := range lines {
		if strings.Contains(l, "http-request deny") {
			denies++
			if !strings.Contains(lines[i-1], "str(geo) if ") {
				t.Errorf("unmarked deny: %s", l)
			}
		}
	}
	if denies != 2 {
		t.Errorf("denies = %d", denies)
	}
}

// geoSample is a whole config HAProxy can run, for a check outside Go:
// GEO_CFG_OUT=<file> go test -run TestWriteGeoSample ./internal/haproxycfg/
const geoSample = `global
    stats socket ipv4@*:9999 level admin

defaults
    mode http
    timeout connect 2s
    timeout client 5s
    timeout server 5s

frontend http_in
    bind :8080
    use_backend api if { path_beg /api }
    default_backend web

frontend origin
    bind 127.0.0.1:8001
    http-request return status 200 content-type "text/css" string "ok" hdr Cache-Control "public, max-age=60"

backend web
    server a 127.0.0.1:8001

backend api
    server b 127.0.0.1:8001
`

func TestWriteGeoSample(t *testing.T) {
	path := os.Getenv("GEO_CFG_OUT")
	if path == "" {
		t.Skip("GEO_CFG_OUT not set")
	}
	deny, logged := denyWeb, logAll
	deny.File, logged.File = "/m/geo_1.lst", "/m/geo_2.lst"
	out := mustRules(t, geoSample, deny, logged, restAll)
	out = mustCache(t, out, "web", cacheSpec(func(s *CacheSpec) { s.Domains = nil }))
	out, err := EnsureLayerMarks(out, geoFront)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A fence that lost its end marker must not take later sections with it.
func TestSetGeoRulesRefusesOpenFence(t *testing.T) {
	broken := strings.Replace(mustRules(t, geoCfg, logAll, denyWeb), "        "+GeoEnd+"\n", "", 1)
	if out, err := SetGeoRules(broken, geoFront, nil); err == nil || out != broken {
		t.Fatalf("accepted: %v\n%s", err, out)
	}
}

func TestGeoBlocks(t *testing.T) {
	on := mustRules(t, geoCfg, denyWeb, logAll)
	marked, err := EnsureLayerMarks(on, geoFront)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(GeoBlocks(on), GeoBlocks(strings.ReplaceAll(marked, "\n", "\r\n"))) {
		t.Error("marks or CRLF count as a difference")
	}
	if reflect.DeepEqual(GeoBlocks(on), GeoBlocks(mustRules(t, geoCfg, logAll))) || len(GeoBlocks(geoCfg)) != 0 {
		t.Error("difference not seen")
	}
}
