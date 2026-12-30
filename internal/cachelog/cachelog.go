// Package cachelog reads the HAProxy log for what the static file cache did.
// HAProxy cannot list the addresses it holds, only hashes, so the files shown
// are the ones it has answered from the cache.
package cachelog

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"haproxy-gui/internal/haproxylog"
)

// cacheServer is the server name HAProxy logs for a cache hit.
const cacheServer = "<CACHE>"

// maxFiles bounds the files kept per pool: clients choose the paths.
const maxFiles = 10000

// File is one address answered from the cache.
type File struct {
	Host, Path, Ext string
	Size            int64 // bytes of the latest hit, headers included
	Hits            int
	Bytes           int64
	Last            time.Time
	TLS             bool // the latest hit came over HTTPS
}

// Pool is one pool's figures. Requests counts every GET for a cached file
// type, hit or not.
type Pool struct {
	Requests, Hits int
	HitBytes       int64
	Files          []File
	Truncated      bool
}

// Summarize reads the log since a time. exts maps each pool to the file
// extensions it caches; other pools are ignored.
func Summarize(ctx context.Context, logPath string, since time.Time, exts map[string][]string) (map[string]Pool, error) {
	out := map[string]Pool{}
	if len(exts) == 0 {
		return out, nil
	}
	files, err := haproxylog.Archive(logPath)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("log tidak ditemukan: %s", logPath)
	}
	for _, f := range files {
		if f.Skipped != "" && f.Path == filepath.Clean(logPath) {
			return nil, fmt.Errorf("log tidak bisa dibaca: %s", f.Skipped)
		}
	}
	// Rotations last written before the window hold nothing for it.
	files = slices.DeleteFunc(files, func(f haproxylog.ArchiveFile) bool { return !f.To.IsZero() && f.To.Before(since) })
	index := map[string]map[[2]string]int{}
	_, err = haproxylog.ScanArchive(ctx, files, since, time.Time{}, func(l haproxylog.Line) error {
		want := exts[l.Backend]
		ext := strings.ToLower(path.Ext(l.Path))
		if l.Method != "GET" || !slices.Contains(want, ext) || l.Time.Before(since) {
			return nil
		}
		p := out[l.Backend]
		defer func() { out[l.Backend] = p }()
		p.Requests++
		if l.Server != cacheServer {
			return nil
		}
		p.Hits++
		p.HitBytes += l.Bytes
		if index[l.Backend] == nil {
			index[l.Backend] = map[[2]string]int{}
		}
		key := [2]string{haproxylog.NormalizeHost(l.Host), l.Path}
		i, ok := index[l.Backend][key]
		if !ok {
			if len(p.Files) >= maxFiles {
				p.Truncated = true
				return nil
			}
			i = len(p.Files)
			index[l.Backend][key] = i
			p.Files = append(p.Files, File{Host: key[0], Path: key[1], Ext: ext})
		}
		f := &p.Files[i]
		f.Hits++
		f.Bytes += l.Bytes
		if !l.Time.Before(f.Last) {
			f.Last, f.Size, f.TLS = l.Time, l.Bytes, strings.HasSuffix(l.Frontend, "~")
		}
		return nil
	})
	return out, err
}
