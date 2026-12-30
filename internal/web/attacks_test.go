package web

import (
	"encoding/csv"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

type fakeAttackStore struct{ risk []store.IPRisk }

func (f fakeAttackStore) ListTopRisk(int) ([]store.IPRisk, error) { return f.risk, nil }
func (fakeAttackStore) ListPolicyActions(string, int) ([]store.PolicyAction, error) {
	return []store.PolicyAction{{ID: 7}}, nil
}

func attacksHandler(t *testing.T) *AttacksHandler {
	t.Helper()
	db := rollupStore(t)
	at := sumNow.Add(-5 * time.Minute)
	ev := func(ip, layer, path, outcome, country string, n int) store.RollupEvent {
		return store.RollupEvent{Bucket: at, Last: at, Site: "a.id", IP: ip, Layer: layer, Path: path, Outcome: outcome, Country: country, Network: "AS1", N: n}
	}
	if err := db.SaveRollup(store.RollupBatch{Events: []store.RollupEvent{
		ev("198.51.100.1", "waf", "=1+1", "denied", "US", 3),
		ev("198.51.100.2", "waflog", "/Login", "logged", "NL", 2),
		ev("198.51.100.3", "lim", "/api", "denied", "ID", 5),
	}}, store.RollupState{FileID: "y"}); err != nil {
		t.Fatal(err)
	}
	tpl := template.Must(template.New("attacks.html").Parse(`{{.Requests}} permintaan dalam {{.Incidents}} kejadian|tab={{.Tab}}|bars={{len .Bars}}|pending={{len .Attention.Pending}}|denied={{.Denied}}|logged={{.Logged}}|sources={{.Sources}}`))
	return &AttacksHandler{
		Rollup: db, Store: fakeAttackStore{risk: []store.IPRisk{{IP: "198.51.100.3", State: "blocked"}, {IP: "198.51.100.1", State: "normal"}}},
		Templates: tpl, Now: func() time.Time { return sumNow },
	}
}

func getAttacks(t *testing.T, h http.HandlerFunc, target string) *httptest.ResponseRecorder {
	t.Helper()
	r := withUser(httptest.NewRequest("GET", target, nil), store.User{Email: "a@x.id", Role: store.RoleSuperAdmin})
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

func TestAttacksFilters(t *testing.T) {
	h := attacksHandler(t)
	// The rollup holds: ip 20 (/x), waf 3, waflog 2, lim 5.
	for query, want := range map[string]string{
		"":                             "30 permintaan dalam 4 kejadian",
		"?layer=lim":                   "5 permintaan dalam 1 kejadian",
		"?outcome=logged":              "2 permintaan dalam 1 kejadian",
		"?ip=198.51.100.1":             "3 permintaan dalam 1 kejadian",
		"?path=api":                    "5 permintaan dalam 1 kejadian",
		"?country=nl":                  "2 permintaan dalam 1 kejadian",
		"?network=AS1":                 "10 permintaan dalam 3 kejadian",
		"?preset=waf":                  "5 permintaan dalam 2 kejadian",
		"?preset=login":                "2 permintaan dalam 1 kejadian",
		"?preset=risk":                 "5 permintaan dalam 1 kejadian",
		"?preset=logged":               "2 permintaan dalam 1 kejadian",
		"?preset=waf&outcome=denied":   "3 permintaan dalam 1 kejadian",
		"?tab=manual":                  "tab=manual",
		"?range=7d":                    "bars=56",
		"?range=24h":                   "bars=48",
		"?range=1h":                    "bars=12",
		"?layer=&outcome=&preset=&ip=": "30 permintaan",
	} {
		rec := getAttacks(t, h.ServeHTTP, "/security"+query)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%q: %d %q, want %q", query, rec.Code, rec.Body.String(), want)
		}
	}
}

func TestAttacksRejectsUnknownFilter(t *testing.T) {
	h := attacksHandler(t)
	for _, query := range []string{"?layer=x", "?outcome=passed", "?preset=x", "?ip=abc", "?country=USA", "?site=nope.id", "?tab=x"} {
		for _, f := range []http.HandlerFunc{h.ServeHTTP, h.Export} {
			if rec := getAttacks(t, f, "/security"+query); rec.Code != http.StatusBadRequest {
				t.Errorf("%q: %d, want 400", query, rec.Code)
			}
		}
	}
}

func TestAttacksOldLinksGoToEngine(t *testing.T) {
	h := attacksHandler(t)
	for _, query := range []string{"status=open", "rule=path_scan", "severity=high", "wl=saved"} {
		rec := getAttacks(t, h.ServeHTTP, "/security?"+query)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/security/engine?"+query {
			t.Errorf("%s: %d %q", query, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestAttacksExport(t *testing.T) {
	h := attacksHandler(t)
	rec := getAttacks(t, h.Export, "/security/export.csv?layer=waf")
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	if got := strings.Join(rows[0], ","); got != "waktu,IP,negara,domain,path,lapisan,hasil,jumlah" {
		t.Errorf("header %q", got)
	}
	if rows[1][4] != "'=1+1" || rows[1][7] != "3" {
		t.Errorf("row %v", rows[1])
	}
	for _, s := range []string{"=a", "+a", "-a", "@a", "\ta", "\ra"} {
		if csvCell(s) != "'"+s {
			t.Errorf("csvCell(%q) = %q", s, csvCell(s))
		}
	}
}

func TestPolicyReturnTargetManualTab(t *testing.T) {
	if got := policyReturnTarget("/security?tab=manual"); got != "/security?tab=manual" {
		t.Errorf("got %q", got)
	}
}

// Excel with an Indonesian locale splits cells on ";".
func TestCSVCellHasNoSeparator(t *testing.T) {
	if got := csvCell("/x;=cmd|a"); strings.Contains(got, ";") {
		t.Errorf("got %q", got)
	}
}

func TestAttacksSaysWhenDetailIsMissing(t *testing.T) {
	h := attacksHandler(t)
	h.Templates = template.Must(template.New("attacks.html").Parse(`undetailed={{.Undetailed}}`))
	if err := h.Rollup.(*store.Store).SaveRollup(store.RollupBatch{Counts: []store.RollupCount{
		{Bucket: sumNow.Add(-5 * time.Minute), Site: "a.id", Layer: "lim", Outcome: "denied", N: 500},
	}}, store.RollupState{FileID: "c"}); err != nil {
		t.Fatal(err)
	}
	// Counts: ip 20 + lim 10 + lim 500; events: ip 20, waf 3, waflog 2, lim 5.
	if got := getAttacks(t, h.ServeHTTP, "/security?layer=lim").Body.String(); got != "undetailed=505" {
		t.Errorf("got %q", got)
	}
	if got := getAttacks(t, h.ServeHTTP, "/security?path=api").Body.String(); got != "undetailed=0" {
		t.Errorf("got %q", got)
	}
}

func TestAttacksTotals(t *testing.T) {
	rec := getAttacks(t, attacksHandler(t).ServeHTTP, "/security")
	if want := "denied=28|logged=2|sources=4"; !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("got %s, want %s", rec.Body.String(), want)
	}
}
