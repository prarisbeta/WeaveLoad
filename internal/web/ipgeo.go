package web

import (
	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/store"
)

// GeoLocator looks an IP up in the offline GeoIP databases.
type GeoLocator interface {
	Lookup(ip string) geoip.Info
	Credit() string // attribution to show next to the data; may be empty
}

// geoCredit is nil-safe GeoLocator.Credit.
func geoCredit(geo GeoLocator) string {
	if geo == nil {
		return ""
	}
	return geo.Credit()
}

// IPGeo is where an IP comes from: country and ASN from the offline GeoIP
// databases, and the ISP AbuseIPDB reported when the IP was checked live.
type IPGeo struct {
	Country     string `json:"country,omitempty"`
	CountryName string `json:"country_name,omitempty"`
	ASN         uint   `json:"asn,omitempty"`
	ASOrg       string `json:"as_org,omitempty"`
	ISP         string `json:"isp,omitempty"`
}

// Network is the best single label for who operates the IP: AbuseIPDB's
// ISP when known, else the ASN's organisation.
func (g IPGeo) Network() string {
	if g.ISP != "" {
		return g.ISP
	}
	return g.ASOrg
}

func (g IPGeo) empty() bool { return g == IPGeo{} }

// lookupGeo combines both sources for one IP. Neither makes a network call;
// either may be nil. GeoIP wins for the country, AbuseIPDB fills it in when
// no GeoIP database is loaded.
func lookupGeo(geo GeoLocator, intel IntelPeeker, ip string) IPGeo {
	var g IPGeo
	if geo != nil {
		in := geo.Lookup(ip)
		g = IPGeo{Country: in.Country, CountryName: in.CountryName, ASN: in.ASN, ASOrg: in.ASOrg}
	}
	if intel != nil {
		r := intel.Peek(ip)
		g.ISP = r.ISP
		if g.Country == "" {
			g.Country = r.Country
		}
	}
	return g
}

// ipGeoFor looks every distinct IP among events and risks up and returns
// those with anything known. With no source it returns nil, which templates
// and JSON both treat as empty.
func ipGeoFor(geo GeoLocator, intel IntelPeeker, events []store.SecurityEvent, risks []store.IPRisk) map[string]IPGeo {
	if geo == nil && intel == nil {
		return nil
	}
	out := map[string]IPGeo{}
	seen := map[string]bool{}
	add := func(ip string) {
		if seen[ip] {
			return
		}
		seen[ip] = true
		if g := lookupGeo(geo, intel, ip); !g.empty() {
			out[ip] = g
		}
	}
	for _, ev := range events {
		if ev.SubjectType == "ip" {
			add(ev.Subject)
		}
	}
	for _, r := range risks {
		add(r.IP)
	}
	return out
}
