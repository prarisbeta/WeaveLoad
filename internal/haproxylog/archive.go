package haproxylog

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ArchiveFile is the active log or one of its rotations.
type ArchiveFile struct {
	Path    string
	From    time.Time // accept time of the first request
	To      time.Time // last write to the file
	Skipped string    // why the file cannot be read, "" when it can
}

var rotationRE = regexp.MustCompile(`^(\.\d+|-\d{8})?(\.gz)?$`)

// errStop marks an error that came from the caller, not from reading a file.
type errStop struct{ err error }

func (e errStop) Error() string { return e.err.Error() }
func (e errStop) Unwrap() error { return e.err }

// Archive lists the active log and its rotations, oldest first.
func Archive(active string) ([]ArchiveFile, error) {
	dir, base := filepath.Dir(active), filepath.Base(active)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []ArchiveFile
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Name(), base)
		if !ok || !rotationRE.MatchString(rest) || e.IsDir() {
			continue
		}
		info, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // rotated away while listing
		}
		f := ArchiveFile{Path: filepath.Join(dir, e.Name())}
		if err == nil {
			f.To = info.ModTime()
			err = readLines(f.Path, func(raw string) error {
				if f.From = acceptTime(raw); !f.From.IsZero() {
					return errStop{io.EOF}
				}
				return nil
			})
		}
		if err != nil && !errors.Is(err, io.EOF) {
			f.Skipped = err.Error()
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].From.Before(out[j].From) })
	return out, nil
}

// ScanArchive calls fn for every line of the files whose accept time is in
// [since, until); a zero bound is open. An unreadable file is returned in
// skipped and the rest are still read. An error from fn stops the scan.
func ScanArchive(ctx context.Context, files []ArchiveFile, since, until time.Time, fn func(Line) error) ([]ArchiveFile, error) {
	var skipped []ArchiveFile
	for _, f := range files {
		if f.Skipped != "" {
			skipped = append(skipped, f)
			continue
		}
		err := readLines(f.Path, func(raw string) error {
			if err := ctx.Err(); err != nil {
				return errStop{err}
			}
			t := acceptTime(raw)
			if (!since.IsZero() && t.Before(since)) || (!until.IsZero() && (t.IsZero() || !t.Before(until))) {
				return nil
			}
			if err := fn(parseLine(raw)); err != nil {
				return errStop{err}
			}
			return nil
		})
		var stop errStop
		if errors.As(err, &stop) {
			return skipped, stop.err
		}
		if err != nil {
			f.Skipped = err.Error()
			skipped = append(skipped, f)
		}
	}
	return skipped, ctx.Err()
}

// readLines streams one file, decompressing a ".gz" rotation.
func readLines(path string, fn func(string) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if err := fn(sc.Text()); err != nil {
			return err
		}
	}
	return sc.Err()
}

var millisRE = regexp.MustCompile(`:\d{2}\.(\d{3})\]`)

// AcceptTimeMillis is the accept date with its milliseconds, zero for a line
// that has none. Line.Time stays at whole seconds.
func AcceptTimeMillis(raw string) time.Time {
	t := acceptTime(raw)
	if m := millisRE.FindStringSubmatch(raw); m != nil && !t.IsZero() {
		ms, _ := strconv.Atoi(m[1])
		t = t.Add(time.Duration(ms) * time.Millisecond)
	}
	return t
}
