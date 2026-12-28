package web

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
)

// installLists writes the list files and applies updated. On failure the old
// lists come back and current is loaded again. The caller holds s.mu.
func (s *PoolService) installLists(r *http.Request, action, summary string, files map[string][]byte, updated, current string) error {
	paths := slices.Sorted(maps.Keys(files))
	old := map[string][]byte{}
	for _, path := range paths {
		_, raw, err := listed(path)
		if err != nil {
			return fmt.Errorf("daftar lama tidak bisa dibaca: %w", err)
		}
		old[path] = raw
	}
	write := func(content map[string][]byte) error {
		var errs []error
		for _, path := range paths {
			errs = append(errs, writeList(path, content[path]))
		}
		return errors.Join(errs...)
	}
	// The apply helper reloads on its own roll-back while the new lists are
	// still on disk, so the old config is applied once more after it.
	restore := func() string {
		if err := write(old); err != nil {
			return " Daftar lama tidak bisa dikembalikan: " + err.Error()
		}
		res, ok, fail := s.apply(r, action+".restore", "frontend", "previous lists loaded again", current)
		switch {
		case fail != nil && !fail.applied:
			return " Daftar lama belum dimuat ulang: " + fail.msg
		case fail == nil && !ok:
			return " Daftar lama belum dimuat ulang: " + res.Message
		}
		return ""
	}
	if err := write(files); err != nil {
		return fmt.Errorf("daftar tidak bisa ditulis: %w", errors.Join(err, write(old)))
	}
	res, ok, fail := s.applyConfig(r, action+".save", "frontend", summary, updated)
	switch {
	case fail != nil && fail.applied:
		return fmt.Errorf("%w, tetapi: %s", errApplied, fail.msg)
	case fail != nil:
		return errors.New(fail.msg + restore())
	case !ok:
		return errors.New(res.Message + restore())
	}
	return nil
}
