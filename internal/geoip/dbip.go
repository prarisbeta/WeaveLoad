package geoip

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// DB-IP publishes its free "Lite" databases once a month under a fixed,
// dated name. Only these two files are ever downloaded, and only from this
// host, so the updater cannot be pointed at an arbitrary URL.
const (
	dbipBaseURL = "https://download.db-ip.com/free"
	// DBIPCountryFile and DBIPASNFile are the local names inside the updater's Dir.
	DBIPCountryFile = "dbip-country-lite.mmdb"
	DBIPASNFile     = "dbip-asn-lite.mmdb"

	maxCompressedBytes = 64 << 20
	maxDatabaseBytes   = 256 << 20
	downloadTimeout    = 5 * time.Minute
)

// ErrNotPublished is returned when a month's file is not available (yet).
var ErrNotPublished = errors.New("not published")

// DBIPUpdater keeps the DB-IP Lite country and ASN databases in Dir current.
// DB-IP Lite is licensed CC BY 4.0: pages showing its data must credit
// DB-IP (see Attribution).
type DBIPUpdater struct {
	Dir     string
	HTTP    *http.Client     // optional
	BaseURL string           // optional, for tests
	Now     func() time.Time // optional, for tests
}

// Attribution is the credit line the CC BY 4.0 license of DB-IP Lite asks for.
const Attribution = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"

// Paths returns the country and ASN database paths the updater writes.
func (u *DBIPUpdater) Paths() (country, asn string) {
	return filepath.Join(u.Dir, DBIPCountryFile), filepath.Join(u.Dir, DBIPASNFile)
}

// Update downloads this month's databases unless they are already present.
// Early in a month, before DB-IP has published, it falls back to last
// month's file when there is no file at all yet.
func (u *DBIPUpdater) Update(ctx context.Context) error {
	if err := os.MkdirAll(u.Dir, 0o750); err != nil {
		return err
	}
	var errs []error
	for _, kind := range []string{"country", "asn"} {
		if err := u.updateOne(ctx, kind); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", kind, err))
		}
	}
	return errors.Join(errs...)
}

func (u *DBIPUpdater) updateOne(ctx context.Context, kind string) error {
	local := filepath.Join(u.Dir, "dbip-"+kind+"-lite.mmdb")
	versionFile := local + ".version"
	now := u.now().UTC()
	months := []string{now.Format("2006-01")}
	if _, err := os.Stat(local); err != nil {
		months = append(months, now.AddDate(0, -1, 0).Format("2006-01"))
	}
	if have, err := os.ReadFile(versionFile); err == nil && strings.TrimSpace(string(have)) == months[0] {
		return nil
	}
	for _, month := range months {
		err := u.download(ctx, kind, month, local)
		if errors.Is(err, ErrNotPublished) {
			continue
		}
		if err != nil {
			return err
		}
		log.Printf("geoip: downloaded DB-IP %s lite %s", kind, month)
		return os.WriteFile(versionFile, []byte(month+"\n"), 0o640)
	}
	return nil // nothing newer published yet; keep what is there
}

func (u *DBIPUpdater) download(ctx context.Context, kind, month, dest string) error {
	base := u.BaseURL
	if base == "" {
		base = dbipBaseURL
	}
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/dbip-%s-lite-%s.mmdb.gz", base, kind, month), nil)
	if err != nil {
		return err
	}
	client := u.HTTP
	if client == nil {
		client = &http.Client{Timeout: downloadTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotPublished
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	zr, err := gzip.NewReader(io.LimitReader(resp.Body, maxCompressedBytes))
	if err != nil {
		return fmt.Errorf("not a gzip file: %w", err)
	}
	defer zr.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	n, err := io.Copy(tmp, io.LimitReader(zr, maxDatabaseBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > maxDatabaseBytes {
		return fmt.Errorf("database larger than %d bytes", maxDatabaseBytes)
	}
	// Refuse to replace a working database with something unreadable.
	r, err := maxminddb.Open(tmp.Name())
	if err != nil {
		return fmt.Errorf("downloaded file is not a valid mmdb: %w", err)
	}
	r.Close()
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dest)
}

func (u *DBIPUpdater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

// Run updates the databases now and then every interval, reloading loc
// after each attempt, until ctx is cancelled.
func (u *DBIPUpdater) Run(ctx context.Context, loc *Locator, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := u.Update(ctx); err != nil {
			log.Printf("geoip: update: %v", err)
		}
		loc.Reload()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// WatchFiles reloads loc every interval so databases replaced on disk by an
// external tool (for example MaxMind's geoipupdate) are picked up.
func WatchFiles(ctx context.Context, loc *Locator, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			loc.Reload()
		}
	}
}
