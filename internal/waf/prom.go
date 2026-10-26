// Package waf watches a coraza-spoa daemon on the same host: its Prometheus
// metrics and health endpoint, and its JSON log, which becomes security
// events. It only reads; changing the daemon goes through a root helper.
package waf

import (
	"bufio"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// Sample is one line of Prometheus text exposition.
type Sample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// maxMetricsBytes bounds what one scrape may read.
const maxMetricsBytes = 4 << 20

// ParseProm reads the Prometheus text format (HELP/TYPE comments are
// skipped, timestamps ignored). Lines it cannot read are dropped, so a
// partial scrape still yields what it can.
func ParseProm(r io.Reader) []Sample {
	var out []Sample
	sc := bufio.NewScanner(io.LimitReader(r, maxMetricsBytes))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if s, ok := parseSample(line); ok {
			out = append(out, s)
		}
	}
	return out
}

func parseSample(line string) (Sample, bool) {
	var s Sample
	rest := line
	if i := strings.IndexByte(line, '{'); i >= 0 {
		j := strings.LastIndexByte(line, '}')
		if j < i {
			return s, false
		}
		s.Name = line[:i]
		s.Labels = parseLabels(line[i+1 : j])
		rest = line[j+1:]
	} else {
		sp := strings.IndexAny(line, " \t")
		if sp < 0 {
			return s, false
		}
		s.Name = line[:sp]
		rest = line[sp:]
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return s, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return s, false
	}
	s.Value = v
	return s, s.Name != ""
}

// parseLabels reads `a="x",b="y\"z"`; it honours the three escapes the
// format defines (\\, \", \n).
func parseLabels(in string) map[string]string {
	labels := map[string]string{}
	for len(in) > 0 {
		eq := strings.IndexByte(in, '=')
		if eq < 0 || eq+1 >= len(in) || in[eq+1] != '"' {
			break
		}
		name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(in[:eq]), ","))
		var val strings.Builder
		i := eq + 2
		for ; i < len(in); i++ {
			c := in[i]
			if c == '\\' && i+1 < len(in) {
				i++
				switch in[i] {
				case 'n':
					val.WriteByte('\n')
				default:
					val.WriteByte(in[i])
				}
				continue
			}
			if c == '"' {
				break
			}
			val.WriteByte(c)
		}
		labels[name] = val.String()
		in = strings.TrimPrefix(strings.TrimSpace(in[min(i+1, len(in)):]), ",")
	}
	return labels
}

// sum adds up the samples named name whose labels contain every match pair.
func sum(samples []Sample, name string, match map[string]string) float64 {
	var total float64
next:
	for _, s := range samples {
		if s.Name != name {
			continue
		}
		for k, v := range match {
			if s.Labels[k] != v {
				continue next
			}
		}
		total += s.Value
	}
	return total
}

// quantile estimates the q-quantile of a histogram from its cumulative
// buckets, summed across all label sets, interpolating inside the bucket
// like PromQL's histogram_quantile. NaN when there are no observations.
func quantile(samples []Sample, name string, q float64, match map[string]string) float64 {
	byLE := map[float64]float64{}
next:
	for _, s := range samples {
		if s.Name != name+"_bucket" {
			continue
		}
		for k, v := range match {
			if s.Labels[k] != v {
				continue next
			}
		}
		le, err := strconv.ParseFloat(s.Labels["le"], 64)
		if err != nil {
			continue
		}
		byLE[le] += s.Value
	}
	if len(byLE) == 0 {
		return math.NaN()
	}
	bounds := make([]float64, 0, len(byLE))
	for le := range byLE {
		bounds = append(bounds, le)
	}
	sort.Float64s(bounds)
	total := byLE[bounds[len(bounds)-1]]
	if total == 0 {
		return math.NaN()
	}
	rank := q * total
	prevBound, prevCount := 0.0, 0.0
	for _, le := range bounds {
		count := byLE[le]
		if count >= rank {
			if math.IsInf(le, 1) {
				return prevBound
			}
			if count == prevCount {
				return le
			}
			return prevBound + (le-prevBound)*(rank-prevCount)/(count-prevCount)
		}
		prevBound, prevCount = le, count
	}
	return prevBound
}
