package timemachine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/security"
)

// Kinds of simulation and states of a job.
const (
	KindRate   = "rate"
	KindBlock  = "block"
	KindDetect = "detect"

	StateRunning   = "running"
	StateDone      = "done"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

const (
	keptJobs           = 5
	defaultMaxRequests = 2_000_000
	defaultTimeout     = 10 * time.Minute
	maxDetectLines     = 200_000 // same bound as the policy replay
)

// Spec is what to simulate.
type Spec struct {
	Kind          string
	Pool          string
	RPS           int
	ExcludeStatic bool
	Block         []netip.Prefix
	// IgnoreCloudflare counts the visitor behind Cloudflare, not the connection.
	IgnoreCloudflare bool
	Thresholds       security.Thresholds // for KindDetect
	Since, Until     time.Time           // zero is open

	// The limit in force on the pool, for the accuracy check; 0 when none.
	ActiveRPS           int
	ActiveExcludeStatic bool
	ActiveIgnoreCF      bool
	ActiveIPv4Only      bool // the rule in force predates IPv6 limiting
	ActiveSince         time.Time
}

// Job is one simulation and, once done, its report.
type Job struct {
	ID       string
	Spec     Spec
	State    string
	Progress int // percent of the log files read
	Err      string
	Report   *Report
	Files    []haproxylog.ArchiveFile // every log file found, with the unreadable ones marked
}

// Runner runs one simulation at a time and remembers the last few in memory.
type Runner struct {
	LogPath        string
	Allow          func() []netip.Prefix  // nil: no allowlist
	HostMap        func() map[string]bool // hosts whose 429 is not the limit's; nil: none
	Facts          Facts
	MaxRequests    int
	MaxDetectLines int
	Timeout        time.Duration

	mu     sync.Mutex
	jobs   []*Job // newest first
	cancel context.CancelFunc
	seq    int
}

// ErrBusy means a simulation is already running.
var ErrBusy = errors.New("another simulation is running")

// Start begins s in the background and returns the job ID.
func (r *Runner) Start(s Spec) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil {
		return "", ErrBusy
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	r.cancel = cancel
	r.seq++
	j := &Job{ID: strconv.Itoa(r.seq), Spec: s, State: StateRunning}
	r.jobs = append([]*Job{j}, r.jobs...)
	r.jobs = r.jobs[:min(len(r.jobs), keptJobs)]
	go r.work(ctx, cancel, j)
	return j.ID, nil
}

// Get returns a copy of one job.
func (r *Runner) Get(id string) (Job, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, j := range r.jobs {
		if j.ID == id {
			return *j, true
		}
	}
	return Job{}, false
}

// List returns copies of the remembered jobs, newest first.
func (r *Runner) List() []Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Job, len(r.jobs))
	for i, j := range r.jobs {
		out[i] = *j
	}
	return out
}

// Cancel stops the job if it is still running.
func (r *Runner) Cancel(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil && len(r.jobs) > 0 && r.jobs[0].ID == id {
		r.cancel()
	}
}

func (r *Runner) work(ctx context.Context, cancel context.CancelFunc, j *Job) {
	var rep *Report
	var err error
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("simulation crashed: %v", p)
		}
		cancel()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.cancel = nil
		switch {
		case errors.Is(err, context.Canceled):
			j.State = StateCancelled
		case errors.Is(err, context.DeadlineExceeded):
			j.State, j.Err = StateFailed, "Batas waktu habis. Pilih rentang lebih pendek."
		case err != nil:
			log.Printf("simulation %s: %v", j.ID, err)
			j.State, j.Err = StateFailed, err.Error()
		default:
			j.State, j.Progress, j.Report = StateDone, 100, rep
		}
	}()
	rep, err = r.simulate(ctx, j)
}

func (r *Runner) simulate(ctx context.Context, j *Job) (*Report, error) {
	s := j.Spec
	var hosts map[string]bool
	if r.HostMap != nil {
		hosts = r.HostMap()
	}
	var allow []netip.Prefix
	if r.Allow != nil {
		allow = r.Allow()
	}
	limit := r.MaxRequests
	if limit == 0 {
		limit = defaultMaxRequests
	}
	if s.Kind == KindDetect {
		if s.Since.IsZero() || s.Until.IsZero() || s.Until.Sub(s.Since) > 25*time.Hour { // 25: a clock change
			return nil, errors.New("simulasi detektor dibatasi satu hari")
		}
		limit = r.MaxDetectLines
		if limit == 0 {
			limit = maxDetectLines
		}
	}
	files, err := haproxylog.Archive(r.LogPath)
	if err != nil {
		return nil, fmt.Errorf("log tidak bisa dibaca: %w", err)
	}
	r.setFiles(j, files, 0)

	var reqs []Request
	var lines []haproxylog.Line
	cut := false // detector lines were dropped
	seen := append([]haproxylog.ArchiveFile(nil), files...)
	for i, f := range files {
		outside := (!s.Since.IsZero() && f.Skipped == "" && f.To.Before(s.Since)) ||
			(!s.Until.IsZero() && !f.From.IsZero() && !f.From.Before(s.Until))
		if outside {
			continue
		}
		mark, lineMark := len(reqs), len(lines)
		skipped, err := haproxylog.ScanArchive(ctx, files[i:i+1], s.Since, s.Until, func(l haproxylog.Line) error {
			if l.ClientIP == "" || (s.Kind == KindRate && l.Backend != s.Pool) {
				return nil
			}
			if s.Kind == KindDetect {
				lines = append(lines, l)
				// Keep the newest lines, as the policy replay does.
				if len(lines) >= 2*limit {
					drop := len(lines) - limit
					lines = append(lines[:0], lines[drop:]...)
					lineMark = max(lineMark-drop, 0)
					cut = true
				}
				return nil
			}
			if s.Kind == KindRate && hosts[haproxylog.NormalizeHost(l.Host)] {
				return nil
			}
			req, _ := FromLine(l)
			if req.At == 0 {
				return nil
			}
			if len(reqs) >= limit {
				return fmt.Errorf("lebih dari %d request. Pilih rentang lebih pendek", limit)
			}
			reqs = append(reqs, req)
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(skipped) > 0 { // half a file would pass for a whole one
			seen[i] = skipped[0]
			reqs, lines = reqs[:mark], lines[:min(lineMark, len(lines))]
		}
		r.setFiles(j, seen, (i+1)*90/len(files))
	}
	if s.Kind == KindDetect {
		rep := &Report{}
		if len(lines) > limit {
			lines, cut = lines[len(lines)-limit:], true
		}
		if cut {
			rep.From = lines[0].Time
		}
		rep.Assessed = len(lines)
		all := detections(security.Replay(lines, s.Thresholds))
		rep.DetectionTotal, rep.Detections = len(all), slices.Clone(all[:min(len(all), topRows)])
		return rep, ctx.Err()
	}
	SortByTime(reqs)
	// Lookups stop as soon as the job is cancelled or out of time.
	facts := stoppable{r.Facts, ctx}
	total := len(reqs)

	if s.Kind == KindBlock {
		reqs = keyed(reqs[:0], reqs, true)
		v := Verdicts{Refused: make([]bool, 0, len(reqs))}
		for from := 0; from < len(reqs); from += 10_000 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			v.Refused = append(v.Refused, Block(reqs[from:min(from+10_000, len(reqs))], s.Block, allow).Refused...)
		}
		rep := Summarize(reqs, v, total-len(reqs), facts)
		return &rep, ctx.Err()
	}

	// The accuracy check reads the log as the rule in force sees it, which may
	// differ from the simulated one, so it is done before reqs is rewritten.
	var accuracy *Accuracy
	if s.ActiveRPS > 0 {
		from := sort.Search(len(reqs), func(i int) bool { return reqs[i].At >= s.ActiveSince.UnixMilli() })
		tail := keyed(nil, reqs[from:], s.ActiveIgnoreCF)
		if s.ActiveIPv4Only {
			tail = slices.DeleteFunc(tail, func(q Request) bool { return !q.IP.Is4() })
		}
		logged := map[netip.Addr]int{}
		for _, q := range tail {
			if q.Status == 429 && q.NoSrv {
				logged[q.IP]++
			}
		}
		accuracy = CompareAccuracy(tail, RateLimit(tail, s.ActiveRPS, s.ActiveExcludeStatic, allow), logged)
	}
	reqs = keyed(reqs[:0], reqs, s.IgnoreCloudflare)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	v := RateLimit(reqs, s.RPS, s.ExcludeStatic, allow)
	rep := Summarize(reqs, v, total-len(reqs), facts)
	rep.Accuracy = accuracy
	for _, rps := range []int{max(s.RPS/2, 1), s.RPS, s.RPS * 2} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		at := RateLimit(reqs, rps, s.ExcludeStatic, allow)
		ips := map[netip.Addr]bool{}
		n := 0
		for i, refused := range at.Refused {
			if refused {
				n++
				ips[reqs[i].IP] = true
			}
		}
		rep.Compare = append(rep.Compare, Point{RPS: rps, Refused: n, IPs: len(ips)})
	}
	return &rep, ctx.Err()
}

// detections folds the per-minute findings into one row per rule and subject.
func detections(found []security.Detection) []DetectionRow {
	type key struct{ rule, subject string }
	most := map[key]int{}
	for _, d := range found {
		k := key{string(d.Rule), d.Subject}
		most[k] = max(most[k], d.Count)
	}
	out := make([]DetectionRow, 0, len(most))
	for k, n := range most {
		out = append(out, DetectionRow{Rule: k.rule, Subject: k.subject, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Rule+out[i].Subject < out[j].Rule+out[j].Subject
	})
	return out
}

type stoppable struct {
	Facts
	ctx context.Context
}

func (s stoppable) Suspicious(ip string) bool {
	return s.ctx.Err() != nil || s.Facts.Suspicious(ip)
}

func (r *Runner) setFiles(j *Job, files []haproxylog.ArchiveFile, progress int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j.Files = append([]haproxylog.ArchiveFile(nil), files...)
	j.Progress = progress
}
