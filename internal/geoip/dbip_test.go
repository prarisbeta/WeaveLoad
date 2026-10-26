package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func gzipFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(raw)
	zw.Close()
	return buf.Bytes()
}

// dbipServer serves the given file names (e.g. "dbip-country-lite-2026-10.mmdb.gz")
// and 404 for everything else, counting requests per name.
type dbipServer struct {
	mu    sync.Mutex
	files map[string][]byte
	hits  map[string]int
}

func (s *dbipServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	s.mu.Lock()
	s.hits[name]++
	body, ok := s.files[name]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(body)
}

func newDBIPFixture(t *testing.T) (country, asn []byte) {
	t.Helper()
	c, a := testDBs(t, "DBIP-Country-Lite", "DBIP-ASN-Lite")
	return gzipFile(t, c), gzipFile(t, a)
}

func TestDBIPUpdater_FallsBackToLastMonthThenSkipsCurrentVersion(t *testing.T) {
	country, asn := newDBIPFixture(t)
	srv := &dbipServer{hits: map[string]int{}, files: map[string][]byte{
		// Early in the month: only September is published.
		"dbip-country-lite-2026-09.mmdb.gz": country,
		"dbip-asn-lite-2026-09.mmdb.gz":     asn,
	}}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	now := time.Date(2026, 10, 1, 3, 0, 0, 0, time.UTC)
	u := &DBIPUpdater{Dir: t.TempDir(), BaseURL: ts.URL, Now: func() time.Time { return now }}
	if err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, a := u.Paths()
	loc := Open(c, a)
	t.Cleanup(loc.Close)
	if got := loc.Lookup("18.141.238.237"); got.Country != "SG" || got.ASN != 16509 {
		t.Fatalf("after fallback download, lookup = %+v", got)
	}

	// October appears; the next run replaces the September files.
	srv.mu.Lock()
	srv.files["dbip-country-lite-2026-10.mmdb.gz"] = country
	srv.files["dbip-asn-lite-2026-10.mmdb.gz"] = asn
	srv.mu.Unlock()
	if err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v, _ := os.ReadFile(c + ".version"); strings.TrimSpace(string(v)) != "2026-10" {
		t.Errorf("version = %q, want 2026-10", v)
	}

	// Already current: no further download.
	if err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	// One 404 before it was published, one download, nothing after.
	if n := srv.hits["dbip-country-lite-2026-10.mmdb.gz"]; n != 2 {
		t.Errorf("October country file requested %d times, want 2", n)
	}
}

func TestDBIPUpdater_RejectsInvalidDownloadAndKeepsExistingFile(t *testing.T) {
	country, asn := newDBIPFixture(t)
	var junk bytes.Buffer
	zw := gzip.NewWriter(&junk)
	zw.Write([]byte("<html>not a database</html>"))
	zw.Close()

	srv := &dbipServer{hits: map[string]int{}, files: map[string][]byte{
		"dbip-country-lite-2026-09.mmdb.gz": country,
		"dbip-asn-lite-2026-09.mmdb.gz":     asn,
		"dbip-country-lite-2026-10.mmdb.gz": junk.Bytes(),
		"dbip-asn-lite-2026-10.mmdb.gz":     []byte("not even gzip"),
	}}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	month := time.Date(2026, 9, 15, 0, 0, 0, 0, time.UTC)
	u := &DBIPUpdater{Dir: t.TempDir(), BaseURL: ts.URL, Now: func() time.Time { return month }}
	if err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	month = time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	if err := u.Update(context.Background()); err == nil {
		t.Fatal("want an error for the invalid October files")
	}
	c, a := u.Paths()
	loc := Open(c, a)
	t.Cleanup(loc.Close)
	if got := loc.Lookup("18.141.238.237"); got.Country != "SG" || got.ASN != 16509 {
		t.Errorf("September databases must survive a bad download, lookup = %+v", got)
	}
	leftovers, _ := filepath.Glob(filepath.Join(u.Dir, ".download-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left behind: %v", leftovers)
	}
}
