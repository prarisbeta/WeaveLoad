// Package rollup reads the new lines of the HAProxy access log and keeps the
// counts behind the Ringkasan and Serangan pages.
package rollup

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/security/crawler"
	"haproxy-gui/internal/store"
)

const (
	bucket   = 5 * time.Minute
	maxLines = 50000   // lines per Tick
	maxLine  = 1 << 20 // bytes; a longer line is skipped
	maxValue = 200     // bytes of a path or name a client chose
)

// Store keeps the rollup.
type Store interface {
	RollupState() (store.RollupState, error)
	SaveRollup(store.RollupBatch, store.RollupState) error
}

// GeoLocator names the country and network of an address.
type GeoLocator interface{ Lookup(ip string) geoip.Info }

// Collector reads LogPath from where it stopped last.
type Collector struct {
	LogPath   string
	Store     Store
	Geo       GeoLocator               // nil leaves country and network out
	Frontends []string                 // only these frontends are counted
	Sites     func() ([]string, error) // domains from the maps, never capped
}

// Run ticks every minute until ctx ends, sooner while there is a backlog.
func (c *Collector) Run(ctx context.Context) {
	last := ""
	for {
		more, err := c.Tick()
		// The same failure every minute is reported once.
		if msg := fmt.Sprint(err); err != nil && msg != last {
			log.Printf("rollup: %v", err)
			last = msg
		} else if err == nil {
			last = ""
		}
		wait := time.Minute
		if more {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Tick counts at most maxLines new lines. more reports that lines are left.
func (c *Collector) Tick() (more bool, err error) {
	st, err := c.Store.RollupState()
	if err != nil {
		return false, err
	}
	id, err := fileID(c.LogPath)
	if err != nil || id == "" {
		return false, err
	}
	path := c.LogPath
	if st.FileID != id {
		// The log was rotated: finish the old file first.
		if old := c.rotated(st.FileID); old != "" {
			if info, err := os.Stat(old); err == nil && info.Size() > st.Offset {
				path = old
			}
		}
		if path == c.LogPath {
			st.FileID, st.Offset = id, 0
		}
	}

	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if st.Offset > info.Size() {
		st.Offset = 0
	}
	if _, err := f.Seek(st.Offset, io.SeekStart); err != nil {
		return false, err
	}

	agg := newAggregate(c, st.MarksSince)
	r := bufio.NewReaderSize(f, maxLine)
	read, full := 0, false
	for ; read < maxLines; read++ {
		raw, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// Skip the rest of an oversized line.
			n := len(raw)
			for errors.Is(err, bufio.ErrBufferFull) {
				raw, err = r.ReadSlice('\n')
				n += len(raw)
			}
			if err == nil {
				st.Offset += int64(n)
				continue
			}
		}
		if errors.Is(err, io.EOF) {
			if path != c.LogPath {
				// Nothing more will be written to a rotated file.
				st.Offset += int64(len(raw))
			}
			break // a half-written line waits for the next Tick
		}
		if err != nil {
			return false, err
		}
		st.Offset += int64(len(raw))
		agg.add(string(raw[:len(raw)-1]))
	}
	full = read == maxLines
	st.MarksSince = agg.marksSince
	batch := agg.batch()
	if c.Sites != nil {
		batch.Known, _ = c.Sites() // without the maps every domain is capped
	}
	if err := c.Store.SaveRollup(batch, st); err != nil {
		return false, err
	}
	// After an old file there is still the current one to read.
	return full || path != c.LogPath, nil
}

// fileID identifies a log file by its first line, which survives the rename
// of a rotation. It is "" while the file has no whole line.
func fileID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	line, err := bufio.NewReader(io.LimitReader(f, maxLine)).ReadBytes('\n')
	if errors.Is(err, io.EOF) && len(line) < maxLine {
		return "", nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:]), nil
}

// rotated finds the renamed log with the given identity.
func (c *Collector) rotated(id string) string {
	if id == "" {
		return ""
	}
	matches, err := filepath.Glob(c.LogPath + "*")
	if err != nil {
		return ""
	}
	for _, m := range matches {
		if m == c.LogPath || strings.HasSuffix(m, ".gz") {
			continue
		}
		if other, err := fileID(m); err == nil && other == id {
			return m
		}
	}
	return ""
}

type countKey struct {
	bucket               time.Time
	site, layer, outcome string
}

type topKey struct {
	hour                             time.Time
	site, dim, value, outcome, layer string
}

type eventKey struct {
	bucket                         time.Time
	site, ip, layer, path, outcome string
}

type aggregate struct {
	c          *Collector
	marksSince time.Time
	geo        map[string]geoip.Info
	counts     map[countKey]int
	top        map[topKey]int
	events     map[eventKey]*store.RollupEvent
}

func newAggregate(c *Collector, marksSince time.Time) *aggregate {
	return &aggregate{c: c, marksSince: marksSince, geo: map[string]geoip.Info{},
		counts: map[countKey]int{}, top: map[topKey]int{}, events: map[eventKey]*store.RollupEvent{}}
}

func short(s string) string {
	if len(s) > maxValue {
		return strings.ToValidUTF8(s[:maxValue], "")
	}
	return s
}

func (a *aggregate) add(raw string) {
	l := haproxylog.Parse(strings.TrimRight(raw, "\r"))
	if l.ClientIP == "" || l.Time.IsZero() || !slices.Contains(a.c.Frontends, strings.TrimSuffix(l.Frontend, "~")) {
		return
	}
	if l.Marked && (a.marksSince.IsZero() || l.Time.Before(a.marksSince)) {
		a.marksSince = l.Time
	}
	outcome := "passed"
	switch l.Layer {
	case "":
	case "waflog", "geolog", "botlog", "challengelog":
		outcome = "logged"
	default:
		outcome = "denied"
	}
	site, path, ip := short(haproxylog.NormalizeHost(l.Host)), short(l.Path), short(l.Visitor)
	b, hour := l.Time.Truncate(bucket), l.Time.Truncate(time.Hour)
	a.counts[countKey{b, site, l.Layer, outcome}]++

	var info geoip.Info
	if a.c.Geo != nil {
		var ok bool
		if info, ok = a.geo[ip]; !ok {
			info = a.c.Geo.Lookup(ip)
			a.geo[ip] = info
		}
	}
	network := ""
	if info.ASN != 0 {
		network = short(fmt.Sprintf("AS%d %s", info.ASN, info.ASOrg))
	}
	dims := map[string]string{"ip": ip, "network": network, "country": info.Country, "page": path}
	if bot, ok := crawler.ByUA(l.UserAgent); ok {
		dims["bot"] = bot.Name
	}
	if l.Layer != "" {
		dims["rule"] = short(l.Layer + "/" + l.Backend)
	}
	for dim, v := range dims {
		if v != "" {
			a.top[topKey{hour, site, dim, v, outcome, l.Layer}]++
		}
	}
	if l.Layer == "" {
		return
	}
	k := eventKey{b, site, ip, l.Layer, path, outcome}
	e := a.events[k]
	if e == nil {
		e = &store.RollupEvent{Bucket: b, Site: site, IP: ip, Layer: l.Layer, Path: path, Outcome: outcome, Country: info.Country, Network: network}
		a.events[k] = e
	}
	e.N++
	if l.Time.After(e.Last) {
		e.Last = l.Time
	}
}

func (a *aggregate) batch() store.RollupBatch {
	var b store.RollupBatch
	for k, n := range a.counts {
		b.Counts = append(b.Counts, store.RollupCount{Bucket: k.bucket, Site: k.site, Layer: k.layer, Outcome: k.outcome, N: n})
	}
	for k, n := range a.top {
		b.Top = append(b.Top, store.RollupTop{Hour: k.hour, Site: k.site, Dim: k.dim, Value: k.value, Outcome: k.outcome, Layer: k.layer, N: n})
	}
	for _, e := range a.events {
		b.Events = append(b.Events, *e)
	}
	return b
}
