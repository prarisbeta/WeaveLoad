package main

import (
	"encoding/json"
	"testing"
)

func feature(code, continent, kind, coords string) string {
	return `{"type":"Feature","properties":{"ISO_A2_EH":"` + code + `","CONTINENT":"` + continent + `"},"geometry":{"type":"` + kind + `","coordinates":` + coords + `}}`
}

func run(t *testing.T, tolerance float64, features ...string) []shape {
	t.Helper()
	src := `{"type":"FeatureCollection","features":[`
	for i, f := range features {
		if i > 0 {
			src += ","
		}
		src += f
	}
	out, err := convert([]byte(src+`]}`), tolerance)
	if err != nil {
		t.Fatal(err)
	}
	var got []shape
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

const square = `[[[0,0],[10,0],[10,10],[0,10],[0,0]]]`

func TestConvert(t *testing.T) {
	got := run(t, 0.1,
		feature("ID", "Asia", "Polygon", square),
		feature("-99", "Asia", "Polygon", square),
		feature("FJ", "Oceania", "MultiPolygon", `[`+square+`,[[[20,0],[30,0],[30,10],[20,0]]]]`))
	if len(got) != 2 || got[0].Code != "FJ" || got[1].Code != "ID" /* FJ is larger */ {
		t.Fatalf("codes = %+v", got)
	}
	if got[0].Continent != "Oceania" || len(got[0].Rings) != 2 {
		t.Errorf("FJ = %+v", got[0])
	}
}

func TestConvertSimplifies(t *testing.T) {
	got := run(t, 0.5, feature("ID", "Asia", "Polygon", `[[[0,0],[5,0.01],[10,0],[10,10],[0,10],[0,0]]]`))
	if n := len(got[0].Rings[0]) / 2; n != 4 {
		t.Errorf("points = %d, want 4: %v", n, got[0].Rings[0])
	}
	// A country made only of specks still has one ring.
	got = run(t, 0.5,
		feature("SG", "Asia", "MultiPolygon", `[[[[103.8,1.30],[103.82,1.30],[103.81,1.31],[103.8,1.30]]],[[[104,1.2],[104.01,1.2],[104,1.21],[104,1.2]]]]`))
	if len(got) != 1 || len(got[0].Rings) != 1 || len(got[0].Rings[0]) < 6 {
		t.Errorf("SG = %+v", got)
	}
}

func TestConvertDateline(t *testing.T) {
	got := run(t, 0.1, feature("RU", "Europe", "Polygon",
		`[[[170,60],[179,60],[-179,60],[-170,60],[-170,70],[-179,70],[179,70],[170,70],[170,60]]]`))
	if len(got[0].Rings) != 2 {
		t.Fatalf("rings = %v", got[0].Rings)
	}
	for _, ring := range got[0].Rings {
		for i := 2; i < len(ring); i += 2 {
			if d := ring[i] - ring[i-2]; d > 180 || d < -180 {
				t.Errorf("ring crosses the map: %v", ring)
			}
		}
	}
}

// An enclosed country must be drawn after the one around it, whatever its code.
func TestConvertDrawsEnclavesOnTop(t *testing.T) {
	got := run(t, 0.1,
		feature("LS", "Africa", "Polygon", `[[[4,4],[6,4],[6,6],[4,6],[4,4]]]`),
		feature("ZA", "Africa", "Polygon", square))
	if got[0].Code != "ZA" || got[1].Code != "LS" {
		t.Errorf("order = %s, %s; want ZA, LS", got[0].Code, got[1].Code)
	}
}
