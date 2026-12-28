package web

import (
	"fmt"
	"strings"

	"haproxy-gui/internal/sysinfo"
)

// HealthCard is the sidebar's server card.
type HealthCard struct {
	Host             string
	Readable         bool // false hides the CPU and memory figures
	Ready            bool // at least two readings
	CPU, Mem         float64
	CPULine, MemLine string // polyline points on a 100x20 canvas
}

func healthCard(host string, pts []sysinfo.HealthPoint, readable bool) HealthCard {
	c := HealthCard{Host: host, Readable: readable}
	if len(pts) < 2 {
		return c
	}
	cpu, mem := make([]string, len(pts)), make([]string, len(pts))
	for i, p := range pts {
		x := float64(i) * 100 / float64(len(pts)-1)
		cpu[i] = fmt.Sprintf("%.1f,%.1f", x, 20-p.CPU/5)
		mem[i] = fmt.Sprintf("%.1f,%.1f", x, 20-p.Mem/5)
	}
	last := pts[len(pts)-1]
	c.Ready, c.CPU, c.Mem = true, last.CPU, last.Mem
	c.CPULine, c.MemLine = strings.Join(cpu, " "), strings.Join(mem, " ")
	return c
}
