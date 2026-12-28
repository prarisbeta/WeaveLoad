package sysinfo

import (
	"context"
	"sync"
	"time"
)

// HealthPoint is one reading, both in percent.
type HealthPoint struct{ CPU, Mem float64 }

// History keeps the last readings in memory for the sidebar card. Give it its
// own Sampler: CPUPercent measures since the previous call.
type History struct {
	s    *Sampler
	size int

	mu     sync.Mutex
	points []HealthPoint
	primed bool // the CPU baseline has been taken
}

// NewHistory keeps at most size readings from s.
func NewHistory(s *Sampler, size int) *History { return &History{s: s, size: size} }

// Sample takes one reading. The first only sets the CPU baseline.
func (h *History) Sample() error {
	cpu, err := h.s.CPUPercent()
	if err != nil {
		return err
	}
	mem, err := h.s.MemoryUsage()
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.primed {
		h.primed = true
		return nil
	}
	h.points = append(h.points, HealthPoint{CPU: cpu, Mem: mem.UsedPercent})
	if len(h.points) > h.size {
		h.points = append([]HealthPoint(nil), h.points[len(h.points)-h.size:]...)
	}
	return nil
}

// Run samples at once and then every interval until ctx ends.
func (h *History) Run(ctx context.Context, every time.Duration) {
	_ = h.Sample()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = h.Sample() // the card says when nothing can be read
		}
	}
}

// Points returns the readings, oldest first, and whether the host could ever
// be read.
func (h *History) Points() ([]HealthPoint, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]HealthPoint(nil), h.points...), h.primed
}
