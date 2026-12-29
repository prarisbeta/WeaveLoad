package haproxylog

import (
	"bytes"
	"io"
	"os"
	"strings"
)

const (
	followFirst = 64 << 10 // how much of the tail the first call reads
	followMax   = 1 << 20  // most one call reads; anything older is skipped
)

// Follow returns the request lines written to path after offset after, and the
// offset to pass next time. A negative after is the first call. skipped reports
// that more than followMax arrived and the older part was left out. A line
// without its newline yet waits for the next call.
func Follow(path string, after int64) (lines []Line, next int64, skipped bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, false, err
	}
	size := st.Size()
	start, cut := after, false // cut: start may fall inside a line
	switch {
	case after < 0:
		if start = size - followFirst; start < 0 {
			start = 0
		}
		cut = start > 0
	case after > size: // rotated
		start = 0
	case after > 0:
		// A position handed out here follows a newline. Anything else means
		// the file was replaced by one already longer than the old one.
		var b [1]byte
		if _, err := f.ReadAt(b[:], after-1); err != nil {
			return nil, 0, false, err
		}
		if b[0] != '\n' {
			start, skipped = 0, true
		}
	}
	if size-start > followMax {
		start, cut, skipped = size-followMax, true, true
	}
	if cut {
		start-- // the byte before tells whether start begins a line
	}
	buf, err := io.ReadAll(io.NewSectionReader(f, start, size-start))
	if err != nil {
		return nil, 0, false, err
	}
	end := bytes.LastIndexByte(buf, '\n') + 1
	next = start + int64(end)
	buf = buf[:end]
	if cut {
		buf = buf[bytes.IndexByte(buf, '\n')+1:]
	}
	for _, raw := range strings.Split(string(buf), "\n") {
		if l := parseLine(raw); l.ClientIP != "" {
			lines = append(lines, l)
		}
	}
	return lines, next, skipped, nil
}
