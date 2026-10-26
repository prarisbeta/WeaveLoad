package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/threatintel"
)

func securityAPIStore(t *testing.T) (*store.Store, int64) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now()
	if err := st.UpsertIPRisk(store.IPRisk{IP: "203.0.113.9", Score: 72, State: "high_risk", FirstSeen: now, LastSeen: now, Detections24h: 1}); err != nil {
		t.Fatal(err)
	}
	id, _, err := st.UpsertSecurityEvent(store.SecurityEvent{
		Fingerprint: "fp1", Rule: "brute_force", Severity: "high", SubjectType: "ip", Subject: "203.0.113.9",
		FirstSeen: now, LastSeen: now, Count: 12, Evidence: map[string]any{"failures": 12},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.UpsertSecurityEvent(store.SecurityEvent{
		Fingerprint: "fp2", Rule: "path_scan", Severity: "medium", SubjectType: "ip", Subject: "198.51.100.7",
		FirstSeen: now, LastSeen: now, Count: 40,
	}); err != nil {
		t.Fatal(err)
	}
	return st, id
}

func TestAPIV1SecurityEventsHandler_ListsFilteredEventsAndTopRisk(t *testing.T) {
	st, _ := securityAPIStore(t)
	h := &APIV1SecurityEventsHandler{Store: st}

	var resp struct {
		Data struct {
			Events  []map[string]any `json:"events"`
			TopRisk []map[string]any `json:"top_risk"`
		} `json:"data"`
		Meta map[string]any `json:"meta"`
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/events", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d: %s", rec.Code, rec.Body)
	}
	decodeBody(t, rec, &resp)
	if len(resp.Data.Events) != 2 || resp.Meta["total"] != float64(2) || resp.Meta["since"] != "24h" {
		t.Errorf("unfiltered = %d events, meta %v; want 2 events in the default 24h window", len(resp.Data.Events), resp.Meta)
	}
	if len(resp.Data.TopRisk) != 1 || resp.Data.TopRisk[0]["IP"] != "203.0.113.9" {
		t.Errorf("top risk = %v, want 203.0.113.9", resp.Data.TopRisk)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/events?rule=brute_force&ip=203.0.113.9&limit=1", nil))
	decodeBody(t, rec, &resp)
	if len(resp.Data.Events) != 1 || resp.Data.Events[0]["Rule"] != "brute_force" || resp.Meta["limit"] != float64(1) {
		t.Errorf("filtered = %v meta %v, want the one brute_force event", resp.Data.Events, resp.Meta)
	}
}

func TestAPIV1SecurityEventsHandler_RejectsBadFilters(t *testing.T) {
	st, _ := securityAPIStore(t)
	h := &APIV1SecurityEventsHandler{Store: st}
	for _, q := range []string{"rule=drop", "severity=x", "status=closed", "ip=not-an-ip", "since=30d"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/events?"+q, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: code = %d, want 400", q, rec.Code)
		}
	}
}

func TestAPIV1SecurityEventHandler_ReturnsEventWithRisk(t *testing.T) {
	st, id := securityAPIStore(t)
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/security/events/{id}", &APIV1SecurityEventHandler{Store: st})

	var resp struct {
		Data struct {
			Event map[string]any `json:"event"`
			Risk  map[string]any `json:"risk"`
		} `json:"data"`
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/security/events/%d", id), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d: %s", rec.Code, rec.Body)
	}
	decodeBody(t, rec, &resp)
	if resp.Data.Event["Rule"] != "brute_force" || resp.Data.Risk["State"] != "high_risk" {
		t.Errorf("detail = %+v, want the brute_force event with its IP's risk", resp.Data)
	}

	for path, want := range map[string]int{"/api/v1/security/events/99999": http.StatusNotFound, "/api/v1/security/events/abc": http.StatusBadRequest} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s: code = %d, want %d", path, rec.Code, want)
		}
	}
}

type fakeIntel map[string]threatintel.Result

func (f fakeIntel) Peek(ip string) threatintel.Result { return f[ip] }

func TestAPIV1SecurityEventsHandler_AddsCountryAndAcceptsMappedIP(t *testing.T) {
	st, _ := securityAPIStore(t)
	h := &APIV1SecurityEventsHandler{Store: st, Intel: fakeIntel{
		"203.0.113.9": {IP: "203.0.113.9", Country: "SG", ISP: "Amazon.com"},
	}}
	var resp struct {
		Data struct {
			Events []map[string]any `json:"events"`
			IPInfo map[string]IPGeo `json:"ip_info"`
		} `json:"data"`
	}
	rec := httptest.NewRecorder()
	// The IPv4-mapped form a client may copy from an old log still finds the plain-IPv4 rows.
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/events?ip=::ffff:203.0.113.9", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d: %s", rec.Code, rec.Body)
	}
	decodeBody(t, rec, &resp)
	if len(resp.Data.Events) != 1 {
		t.Errorf("events = %v, want the one event of 203.0.113.9", resp.Data.Events)
	}
	if g := resp.Data.IPInfo["203.0.113.9"]; g.Country != "SG" || g.ISP != "Amazon.com" {
		t.Errorf("ip_info = %v, want SG / Amazon.com", resp.Data.IPInfo)
	}
	if _, ok := resp.Data.IPInfo["198.51.100.7"]; ok {
		t.Error("an IP with no known country must not appear in ip_info")
	}
}

type fakeGeo map[string]geoip.Info

func (f fakeGeo) Lookup(ip string) geoip.Info { return f[ip] }
func (f fakeGeo) Credit() string              { return "IP geolocation by test" }

func TestAPIV1SecurityEvents_GeoGivesCountryAndASNForEveryIP(t *testing.T) {
	st, id := securityAPIStore(t)
	geo := fakeGeo{
		"203.0.113.9":  {Country: "SG", CountryName: "Singapore", ASN: 16509, ASOrg: "Amazon.com, Inc."},
		"198.51.100.7": {Country: "ID", CountryName: "Indonesia", ASN: 7713, ASOrg: "Telkom Indonesia"},
	}
	// AbuseIPDB knows the ISP of one IP only; GeoIP still covers both.
	intel := fakeIntel{"203.0.113.9": {IP: "203.0.113.9", Country: "US", ISP: "Amazon Data Services Singapore"}}

	var list struct {
		Data struct {
			IPInfo map[string]IPGeo `json:"ip_info"`
		} `json:"data"`
	}
	rec := httptest.NewRecorder()
	(&APIV1SecurityEventsHandler{Store: st, Intel: intel, Geo: geo}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/events", nil))
	decodeBody(t, rec, &list)
	sg, id7 := list.Data.IPInfo["203.0.113.9"], list.Data.IPInfo["198.51.100.7"]
	if sg.Country != "SG" || sg.ASN != 16509 || sg.ISP != "Amazon Data Services Singapore" || sg.Network() != sg.ISP {
		t.Errorf("203.0.113.9 = %+v, want GeoIP country (not AbuseIPDB's), ASN and AbuseIPDB ISP", sg)
	}
	if id7.Country != "ID" || id7.ASN != 7713 || id7.Network() != "Telkom Indonesia" {
		t.Errorf("198.51.100.7 = %+v, want ID / AS7713 from GeoIP alone", id7)
	}

	var detail struct {
		Data struct {
			IPInfo IPGeo `json:"ip_info"`
		} `json:"data"`
	}
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/security/events/{id}", &APIV1SecurityEventHandler{Store: st, Geo: geo})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/security/events/%d", id), nil))
	decodeBody(t, rec, &detail)
	if detail.Data.IPInfo.CountryName != "Singapore" || detail.Data.IPInfo.ASOrg != "Amazon.com, Inc." {
		t.Errorf("detail ip_info = %+v", detail.Data.IPInfo)
	}
}
