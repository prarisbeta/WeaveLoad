package web

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestChallengeRefusesLockoutsAndOpenDoors(t *testing.T) {
	// c.test is routed over plain HTTP only.
	for name, form := range map[string]url.Values{
		"check without https route": {"domain:c.test": {"check"}, "confirm_check": {"1"}},
		"everything exempt":         {"domain:b.test": {"log"}, "exempt": {"/"}},
	} {
		p, cfg := newChallengePage(t)
		os.WriteFile(p.HTTPMap, []byte("b.test web\nc.test web\n"), 0o600)
		if notice := saveChallenge(p, form); !strings.HasPrefix(notice, "Gagal") || len(cfg.savedDrafts) != 0 {
			t.Errorf("%s: accepted: %q", name, notice)
		}
	}
}

func TestChallengePageClearsItsRetryCount(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/challenge.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "sessionStorage.removeItem(key)") {
		t.Error("a visitor who fixes cookies stays stuck")
	}
}

// The installer creates the list files with a comment header.
func TestChallengeIgnoresTheListHeader(t *testing.T) {
	p, cfg := newChallengePage(t)
	header := "# challenge_exempt.lst - managed by haproxy-gui\n"
	os.WriteFile(p.ExemptPath, []byte(header+"/api/\n"), 0o600)
	if got := viewChallenge(p).Exempt; got != "/api/\n" {
		t.Errorf("box = %q", got)
	}
	notice := saveChallenge(p, url.Values{"domain:b.test": {"log"}, "exempt": {header}})
	if strings.HasPrefix(notice, "Gagal") || len(cfg.savedDrafts) == 0 {
		t.Errorf("notice = %q", notice)
	}
}
