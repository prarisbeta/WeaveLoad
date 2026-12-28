package web

import (
	"os"
	"testing"
)

func TestLoadWorldPath(t *testing.T) {
	got, err := loadWorld([]byte(`[{"c":"ID","k":"Asia","p":[[0,0,10,0,10,10]]}]`))
	if err != nil {
		t.Fatal(err)
	}
	want := "M180 90L190 90L190 80Z"
	if len(got) != 1 || got[0].Path != want || got[0].Code != "ID" || got[0].Continent != "Asia" {
		t.Errorf("got %+v, want path %q", got, want)
	}
}

func TestWorldFile(t *testing.T) {
	raw, err := os.ReadFile("../../cmd/haproxy-gui/static/world.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 300*1024 {
		t.Errorf("world.json is %d bytes, limit 300 KB", len(raw))
	}
	shapes, err := loadWorld(raw)
	if err != nil {
		t.Fatal(err)
	}
	// XK (Kosovo) is not in ISO 3166-1 but GeoIP databases report it.
	known := map[string]bool{"XK": true}
	for _, c := range isoCountries {
		known[c.Code] = true
	}
	have := map[string]bool{}
	for _, s := range shapes {
		have[s.Code] = true
		if !known[s.Code] {
			t.Errorf("unknown code %q", s.Code)
		}
	}
	for _, code := range []string{"ID", "SG", "US", "RU"} {
		if !have[code] {
			t.Errorf("%s has no shape", code)
		}
	}
}
