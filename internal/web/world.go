package web

import (
	"encoding/json"
	"strconv"
	"strings"
)

// WorldShape is one country outline, ready to draw on an SVG with
// viewBox="0 0 360 180".
type WorldShape struct{ Code, Continent, Path string }

// LoadWorld reads static/world.json (written by tools/worldmap).
func LoadWorld(raw []byte) ([]WorldShape, error) {
	var in []struct {
		Code      string      `json:"c"`
		Continent string      `json:"k"`
		Rings     [][]float64 `json:"p"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	num := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 32) }
	out := make([]WorldShape, len(in))
	for i, s := range in {
		var b strings.Builder
		for _, ring := range s.Rings {
			for j := 0; j+1 < len(ring); j += 2 {
				cmd := "L"
				if j == 0 {
					cmd = "M"
				}
				b.WriteString(cmd + num(ring[j]+180) + " " + num(90-ring[j+1]))
			}
			b.WriteString("Z")
		}
		out[i] = WorldShape{Code: s.Code, Continent: s.Continent, Path: b.String()}
	}
	return out, nil
}
