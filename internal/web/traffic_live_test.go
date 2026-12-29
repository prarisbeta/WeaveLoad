package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/store"
)

type liveGeo map[string]string

func (g liveGeo) Lookup(ip string) geoip.Info { return geoip.Info{Country: g[ip]} }

func liveLine(ip, server, layer, visitor, host, target string, status int) string {
	return fmt.Sprintf(`%s:5 [01/Dec/2026:10:00:00.000] https_in~ web/%s 0/0/0/1/1 %d 10 - - --NI 1/1/0/0/0 0/0 {%s} gui=%s/%s "GET %s HTTP/1.1"`,
		ip, server, status, host, layer, visitor, target)
}

func liveLog(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "haproxy.log")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type liveReply struct {
	Posisi   int64          `json:"posisi"`
	Baru     int            `json:"baru"`
	Terlewat bool           `json:"terlewat"`
	Negara   map[string]int `json:"negara"`
	Baris    []liveRow      `json:"baris"`
	Serangan []liveRow      `json:"serangan"`
}

func liveGet(t *testing.T, h *TrafficLive, role store.Role, query string) (liveReply, *httptest.ResponseRecorder) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, tmRequest(http.MethodGet, "/api/traffic/live?"+query, role, nil))
	var r liveReply
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatalf("%v: %s", err, w.Body)
		}
	}
	return r, w
}

func plain(ip, host, path string) string {
	return liveLine(ip, "s1", "-", "-", host, path, 200)
}

func TestLiveFirstCall(t *testing.T) {
	h := &TrafficLive{LogPath: liveLog(t, plain("192.0.2.1", "a.id", "/1"), plain("192.0.2.2", "a.id", "/2"), plain("192.0.2.3", "b.id", "/3"))}
	r, _ := liveGet(t, h, store.RoleSuperAdmin, "")
	if r.Baru != 0 || len(r.Negara) != 0 || r.Posisi <= 0 || len(r.Baris) != 3 || r.Baris[0].Path != "/3" || r.Baris[2].Path != "/1" {
		t.Fatalf("%+v", r)
	}
	if bad, _ := liveGet(t, h, store.RoleSuperAdmin, "after=x"); bad.Baru != 0 || len(bad.Baris) != 3 {
		t.Fatalf("bad after: %+v", bad)
	}
}

func TestLiveSince(t *testing.T) {
	p := liveLog(t, plain("192.0.2.1", "a.id", "/1"))
	h := &TrafficLive{LogPath: p, Geo: liveGeo{"192.0.2.1": "ID"}}
	first, _ := liveGet(t, h, store.RoleSuperAdmin, "")
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "%s\n%s\n", plain("192.0.2.1", "a.id", "/2"), plain("192.0.2.1", "a.id", "/3"))
	f.Close()
	r, _ := liveGet(t, h, store.RoleSuperAdmin, fmt.Sprintf("after=%d", first.Posisi))
	if r.Baru != 2 || r.Negara["ID"] != 2 || len(r.Baris) != 2 || r.Baris[0].Negara != "ID" {
		t.Fatalf("%+v", r)
	}
}

func TestLiveSiteFilter(t *testing.T) {
	h := &TrafficLive{LogPath: liveLog(t, plain("192.0.2.1", "a.id", "/1"), plain("192.0.2.2", "b.id", "/2"))}
	r, _ := liveGet(t, h, store.RoleSuperAdmin, "after=0&site=a.id")
	if r.Baru != 1 || len(r.Baris) != 1 || r.Baris[0].Domain != "a.id" {
		t.Fatalf("%+v", r)
	}
}

func TestLiveWithoutViewSecurity(t *testing.T) {
	h := &TrafficLive{LogPath: liveLog(t, plain("192.0.2.1", "a.id", "/1"))}
	_, w := liveGet(t, h, store.RoleViewer, "after=0")
	body := w.Body.String()
	if w.Code != http.StatusOK || strings.Contains(body, `"baris"`) || strings.Contains(body, "192.0.2.1") || !strings.Contains(body, `"baru":1`) {
		t.Fatalf("%d %s", w.Code, body)
	}
}

func TestLiveNoQueryString(t *testing.T) {
	h := &TrafficLive{LogPath: liveLog(t, plain("192.0.2.1", "a.id", "/p?token=abc"))}
	_, w := liveGet(t, h, store.RoleSuperAdmin, "")
	if strings.Contains(w.Body.String(), "token=abc") || !strings.Contains(w.Body.String(), `"/p"`) {
		t.Fatal(w.Body.String())
	}
}

func TestLiveForwardedAddress(t *testing.T) {
	h := &TrafficLive{LogPath: liveLog(t,
		liveLine("104.16.0.1", "s1", "-", "203.0.113.9", "a.id", "/cf", 200),
		liveLine("192.0.2.1", "s1", "-", "203.0.113.9", "a.id", "/forged", 200))}
	r, _ := liveGet(t, h, store.RoleSuperAdmin, "")
	if len(r.Baris) != 2 || r.Baris[0].IP != "192.0.2.1" || r.Baris[1].IP != "203.0.113.9" {
		t.Fatalf("%+v", r.Baris)
	}
}

func TestLiveMarks(t *testing.T) {
	h := &TrafficLive{LogPath: liveLog(t,
		liveLine("192.0.2.1", "<NOSRV>", "geo", "-", "a.id", "/geo", 403),
		liveLine("192.0.2.1", "s1", "waflog", "-", "a.id", "/waflog", 200),
		liveLine("192.0.2.1", "<NOSRV>", "-", "-", "a.id", "/limit", 429),
		liveLine("192.0.2.1", "s1", "-", "-", "a.id", "/app403", 403))}
	r, _ := liveGet(t, h, store.RoleSuperAdmin, "")
	got := map[string]string{}
	for _, b := range r.Baris {
		got[b.Path] = b.Tanda
	}
	want := map[string]string{"/geo": "ditolak", "/waflog": "dicatat", "/limit": "ditolak", "/app403": ""}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestLiveNoLog(t *testing.T) {
	h := &TrafficLive{LogPath: filepath.Join(t.TempDir(), "missing.log")}
	if _, w := liveGet(t, h, store.RoleSuperAdmin, ""); w.Code != http.StatusServiceUnavailable {
		t.Fatal(w.Code)
	}
}

func TestLiveNotStored(t *testing.T) {
	h := &TrafficLive{LogPath: liveLog(t, plain("192.0.2.1", "a.id", "/1"))}
	if _, w := liveGet(t, h, store.RoleSuperAdmin, ""); w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Header())
	}
}

func TestLiveSkipsOwnFrontend(t *testing.T) {
	own := strings.Replace(plain("192.0.2.9", "a.id", "/api/traffic/live"), "https_in~", "https_gui_in~", 1)
	h := &TrafficLive{LogPath: liveLog(t, own, plain("192.0.2.1", "a.id", "/1"))}
	r, _ := liveGet(t, h, store.RoleSuperAdmin, "after=0")
	if r.Baru != 1 || len(r.Baris) != 1 || r.Baris[0].Path != "/1" {
		t.Fatalf("%+v", r)
	}
}

func TestLiveAttacksSurviveBusyTraffic(t *testing.T) {
	lines := []string{liveLine("192.0.2.7", "<NOSRV>", "waf", "-", "a.id", "/attack", 403)}
	for i := 0; i < 80; i++ {
		lines = append(lines, plain("192.0.2.1", "a.id", "/ok"))
	}
	h := &TrafficLive{LogPath: liveLog(t, lines...)}
	r, _ := liveGet(t, h, store.RoleSuperAdmin, "after=0")
	if len(r.Baris) != 50 || len(r.Serangan) != 1 || r.Serangan[0].Path != "/attack" {
		t.Fatalf("%d rows, attacks %+v", len(r.Baris), r.Serangan)
	}
	if _, w := liveGet(t, h, store.RoleViewer, "after=0"); strings.Contains(w.Body.String(), "serangan") {
		t.Fatal(w.Body.String())
	}
}
