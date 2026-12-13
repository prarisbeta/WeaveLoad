package web

import (
	"time"

	"haproxy-gui/internal/certs"
)

// certTileValues are the headline figures above the SSL certificate table.
type certTileValues struct {
	Total        int
	ExpiringSoon int // valid now, but expires within 30 days
	Expired      int
}

// certTiles buckets live certificates by expiry. An expired certificate is not
// also counted as expiring soon.
func certTiles(list []certs.Info, now time.Time) certTileValues {
	v := certTileValues{Total: len(list)}
	for _, c := range list {
		switch {
		case c.Expired(now):
			v.Expired++
		case c.ExpiresWithin30(now):
			v.ExpiringSoon++
		}
	}
	return v
}
