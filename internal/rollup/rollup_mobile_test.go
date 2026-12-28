package rollup

import (
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

// Mobile Googlebot puts its name past character 128.
func TestCollectMobileGooglebot(t *testing.T) {
	c, db, log := setup(t)
	ua := "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.69 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	write(t, log, strings.Replace(line("http_in", "gui=-/- ", "10.0.0.1", "/a"), "{a.id}", "{a.id|"+ua+"}", 1))
	drain(t, c)
	got, err := db.Top("bot", store.RollupQuery{From: at.Add(-time.Hour)}, 10)
	if err != nil || len(got) != 1 || got[0].Value != "Googlebot" {
		t.Errorf("Top(bot) = %+v, %v", got, err)
	}
}
