// Command worldmap turns the Natural Earth countries GeoJSON into the small
// file the traffic map draws from:
//
//	go run ./tools/worldmap ne_50m_admin_0_countries.geojson cmd/haproxy-gui/static/world.json
package main

import (
	"encoding/json"
	"log"
	"math"
	"os"
	"sort"
)

// tolerance, in degrees, is how far a dropped point may lie from the outline.
const tolerance = 0.2

type shape struct {
	Code      string      `json:"c"`
	Continent string      `json:"k"`
	Rings     [][]float64 `json:"p"` // lon,lat,lon,lat,...
}

type point struct{ x, y float64 }

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: worldmap <source.geojson> <target.json>")
	}
	src, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	out, err := convert(src, tolerance)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[2], out, 0o644); err != nil {
		log.Fatal(err)
	}
}

func convert(geojson []byte, tol float64) ([]byte, error) {
	var doc struct {
		Features []struct {
			Properties struct {
				Code      string `json:"ISO_A2_EH"`
				Continent string `json:"CONTINENT"`
			} `json:"properties"`
			Geometry struct {
				Type        string          `json:"type"`
				Coordinates json.RawMessage `json:"coordinates"`
			} `json:"geometry"`
		} `json:"features"`
	}
	if err := json.Unmarshal(geojson, &doc); err != nil {
		return nil, err
	}

	continents := map[string]string{}
	rings := map[string][][]point{}
	for _, f := range doc.Features {
		code := f.Properties.Code
		if len(code) != 2 || code == "-99" {
			continue
		}
		var polygons [][][][2]float64
		var err error
		if f.Geometry.Type == "Polygon" {
			polygons = make([][][][2]float64, 1)
			err = json.Unmarshal(f.Geometry.Coordinates, &polygons[0])
		} else {
			err = json.Unmarshal(f.Geometry.Coordinates, &polygons)
		}
		if err != nil {
			return nil, err
		}
		if continents[code] == "" {
			continents[code] = f.Properties.Continent
		}
		for _, polygon := range polygons {
			if len(polygon) == 0 {
				continue
			}
			// Holes are skipped: the neighbour inside is drawn on top.
			rings[code] = append(rings[code], splitAtDateline(polygon[0])...)
		}
	}

	codes := make([]string, 0, len(rings))
	for code := range rings {
		codes = append(codes, code)
	}
	// Largest first: holes are skipped, so an enclosed country (Lesotho) has
	// to be drawn after the one around it.
	biggestOf := func(code string) (a float64) {
		for _, ring := range rings[code] {
			a = math.Max(a, area(ring))
		}
		return a
	}
	sort.Strings(codes)
	sort.SliceStable(codes, func(i, j int) bool { return biggestOf(codes[i]) > biggestOf(codes[j]) })

	shapes := make([]shape, 0, len(codes))
	for _, code := range codes {
		s := shape{Code: code, Continent: continents[code]}
		var biggest []point
		for _, ring := range rings[code] {
			if area(ring) >= area(biggest) {
				biggest = ring
			}
			if out := flatten(simplify(ring, tol)); len(out) >= 6 && area(ring) >= tol*tol {
				s.Rings = append(s.Rings, out)
			}
		}
		if len(s.Rings) == 0 {
			s.Rings = [][]float64{speck(biggest)}
		}
		shapes = append(shapes, s)
	}
	return json.Marshal(shapes)
}

// splitAtDateline cuts a ring that jumps across longitude 180 into its eastern
// and western halves, so neither draws a line across the whole map.
func splitAtDateline(raw [][2]float64) [][]point {
	var all, east, west []point
	crosses := false
	for i, c := range raw {
		if i == len(raw)-1 && c == raw[0] {
			break // the closing point
		}
		p := point{c[0], c[1]}
		if i > 0 && math.Abs(c[0]-raw[i-1][0]) > 180 {
			crosses = true
		}
		all = append(all, p)
		if p.x >= 0 {
			east = append(east, p)
		} else {
			west = append(west, p)
		}
	}
	if !crosses {
		return [][]point{all}
	}
	return [][]point{east, west}
}

// simplify is Douglas-Peucker on a ring: the ring is cut at the point farthest
// from its start and each half is reduced on its own.
func simplify(ring []point, tol float64) []point {
	if len(ring) < 4 {
		return ring
	}
	far, best := 0, -1.0
	for i, p := range ring {
		if d := math.Hypot(p.x-ring[0].x, p.y-ring[0].y); d > best {
			far, best = i, d
		}
	}
	first := reduce(ring[:far+1], tol)
	second := reduce(append(append([]point{}, ring[far:]...), ring[0]), tol)
	return append(append([]point{}, first[:len(first)-1]...), second[:len(second)-1]...)
}

func reduce(line []point, tol float64) []point {
	if len(line) < 3 {
		return line
	}
	a, b := line[0], line[len(line)-1]
	length := math.Hypot(b.x-a.x, b.y-a.y)
	far, best := 0, 0.0
	for i := 1; i < len(line)-1; i++ {
		p := line[i]
		d := math.Hypot(p.x-a.x, p.y-a.y)
		if length > 0 {
			d = math.Abs((b.x-a.x)*(a.y-p.y)-(a.x-p.x)*(b.y-a.y)) / length
		}
		if d > best {
			far, best = i, d
		}
	}
	if best <= tol {
		return []point{a, b}
	}
	left := reduce(line[:far+1], tol)
	return append(append([]point{}, left[:len(left)-1]...), reduce(line[far:], tol)...)
}

// area is the area of the ring's bounding box, enough to tell islands apart.
func area(ring []point) float64 {
	if len(ring) == 0 {
		return -1
	}
	min, max := ring[0], ring[0]
	for _, p := range ring {
		min.x, min.y = math.Min(min.x, p.x), math.Min(min.y, p.y)
		max.x, max.y = math.Max(max.x, p.x), math.Max(max.y, p.y)
	}
	return (max.x - min.x) * (max.y - min.y)
}

func round(v float64) float64 { return math.Round(v*10) / 10 }

// flatten rounds to one decimal and drops points that then repeat.
func flatten(ring []point) []float64 {
	var out []float64
	for _, p := range ring {
		x, y := round(p.x), round(p.y)
		if n := len(out); n >= 2 && out[n-2] == x && out[n-1] == y {
			continue
		}
		out = append(out, x, y)
	}
	return out
}

// speck is a small triangle for a country too small to survive rounding.
func speck(ring []point) []float64 {
	var x, y float64
	for _, p := range ring {
		x, y = x+p.x/float64(len(ring)), y+p.y/float64(len(ring))
	}
	x, y = round(x), round(y)
	return []float64{x - 0.2, y - 0.2, x + 0.2, y - 0.2, x, y + 0.2}
}
