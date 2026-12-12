package security

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/security/cluster"
)

func TestEngine_DetectionCarriesFrontendAndHost(t *testing.T) {
	thr := DefaultThresholds()
	thr.BruteForceThreshold = 1
	e := NewEngine(thr)
	l := line("1.2.3.4", "POST", "/login", 401)
	l.Frontend, l.Host = "https_in", "www.contoh.id"
	got := e.Ingest([]haproxylog.Line{l}, time.Now())
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	d := got[0]
	if d.Frontend != "https_in" || d.Host != "www.contoh.id" {
		t.Errorf("frontend=%q host=%q", d.Frontend, d.Host)
	}
	if d.Evidence["frontend"] != "https_in" || d.Evidence["host"] != "www.contoh.id" {
		t.Errorf("evidence must carry them too: %v", d.Evidence)
	}
}

func TestClientFingerprint(t *testing.T) {
	a := haproxylog.Line{UserAgent: "Bot/1", AcceptLanguage: "en", HeaderHash: "abcd1234"}
	if ClientFingerprint(a) == "" || ClientFingerprint(a) != ClientFingerprint(a) {
		t.Fatal("fingerprint must be stable and non-empty")
	}
	b := a
	b.UserAgent = "Bot/2"
	if ClientFingerprint(a) == ClientFingerprint(b) {
		t.Error("a different user agent must change the fingerprint")
	}
	if ClientFingerprint(haproxylog.Line{Host: "x"}) != "" {
		t.Error("a log line without the capture has no fingerprint")
	}
}

type fakeGeo struct{ asn uint }

func (g fakeGeo) Lookup(string) geoip.Info {
	return geoip.Info{ASN: g.asn, ASOrg: "Contoso", Country: "ID"}
}

func botLine(ip string) string {
	return fmt.Sprintf(`Sep 26 08:21:12 h haproxy[1]: %s:1234 [26/Sep/2026:08:21:12.000] https_in http_oms/node1 0/0/0/1/1 401 100 - - ---- 1/1/0/0/0 0/0 {www.contoh.id|Bot/1|en|abcd1234} "POST /login HTTP/1.1"`+"\n", ip)
}

func newClusterRunner(t *testing.T, geo GeoLookup) (*Runner, *fakeStore, string) {
	t.Helper()
	path := writeLogFile(t, "")
	tailer, err := haproxylog.NewTailerAtEnd(path)
	if err != nil {
		t.Fatal(err)
	}
	thr := DefaultThresholds()
	thr.BruteForceThreshold = 1
	fs := newFakeStore()
	r := &Runner{Store: fs, Engine: NewEngine(thr), Tailer: tailer, Cluster: cluster.New(cluster.DefaultConfig()), Geo: geo}
	return r, fs, path
}

func clusterEvents(fs *fakeStore) (out []string) {
	for _, e := range fs.events {
		if e.Rule == string(RuleClusterAttack) {
			out = append(out, e.Subject)
		}
	}
	return out
}

func TestRunner_ClusterAttackFiresWhen20IPsShareFingerprint(t *testing.T) {
	r, fs, path := newClusterRunner(t, nil)
	var b strings.Builder
	for i := 0; i < 20; i++ {
		b.WriteString(botLine(fmt.Sprintf("10.0.%d.9", i)))
	}
	appendToFile(t, path, b.String())
	if err := r.Tick(); err != nil {
		t.Fatal(err)
	}
	subjects := clusterEvents(fs)
	if len(subjects) != 1 || !strings.HasPrefix(subjects[0], "fp:") {
		t.Fatalf("cluster events = %v, want one fp group", subjects)
	}
	for _, e := range fs.events {
		if e.Rule != string(RuleClusterAttack) {
			continue
		}
		if e.SubjectType != string(SubjectCluster) || e.Severity != string(SeverityHigh) {
			t.Errorf("type=%q severity=%q", e.SubjectType, e.Severity)
		}
		if e.Evidence["total"] != 20 || e.Evidence["frontends"].([]string)[0] != "https_in" || e.Evidence["hosts"].([]string)[0] != "www.contoh.id" {
			t.Errorf("evidence = %v", e.Evidence)
		}
	}
}

func TestRunner_NoClusterBelowThreshold(t *testing.T) {
	r, fs, path := newClusterRunner(t, nil)
	var b strings.Builder
	for i := 0; i < 19; i++ {
		b.WriteString(botLine(fmt.Sprintf("10.0.%d.9", i)))
	}
	appendToFile(t, path, b.String())
	if err := r.Tick(); err != nil {
		t.Fatal(err)
	}
	if got := clusterEvents(fs); len(got) != 0 {
		t.Errorf("19 IPs formed %v", got)
	}
}

func TestRunner_ClusterReportsASNButMarksItNotBlockable(t *testing.T) {
	r, fs, path := newClusterRunner(t, fakeGeo{asn: 64500})
	var b strings.Builder
	for i := 0; i < 20; i++ {
		b.WriteString(strings.Replace(botLine(fmt.Sprintf("10.0.%d.9", i)), "|Bot/1|en|abcd1234", "|Bot/"+fmt.Sprint(i)+"|en|"+fmt.Sprintf("%08d", i), 1))
	}
	appendToFile(t, path, b.String())
	if err := r.Tick(); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range fs.events {
		if e.Subject == "asn:64500" {
			found = true
			if e.Evidence["blockable"] != false || e.Evidence["as_org"] != "Contoso" {
				t.Errorf("asn evidence = %v", e.Evidence)
			}
		}
	}
	if !found {
		t.Errorf("no asn group in %v", clusterEvents(fs))
	}
}

func TestRunner_ClusterIgnoresAllowlistedIPs(t *testing.T) {
	r, fs, path := newClusterRunner(t, nil)
	r.Whitelist = NewWhitelist(memKV{})
	if err := r.Whitelist.Save([]string{"10.0.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 0; i < 20; i++ {
		b.WriteString(botLine(fmt.Sprintf("10.0.%d.9", i)))
	}
	appendToFile(t, path, b.String())
	if err := r.Tick(); err != nil {
		t.Fatal(err)
	}
	if got := clusterEvents(fs); len(got) != 0 {
		t.Errorf("whitelisted IPs formed %v", got)
	}
}
