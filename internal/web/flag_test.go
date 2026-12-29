package web

import (
	"os"
	"strings"
	"testing"
)

func TestFlag(t *testing.T) {
	got := string(flagImg("ID"))
	if !strings.Contains(got, `src="/static/flags/id.svg"`) || !strings.Contains(got, `alt=""`) {
		t.Errorf("flag(ID) = %q", got)
	}
	for _, code := range []string{"", "??", "Lainnya", "id\"><x", "ZZ"} {
		if got := flagImg(code); got != "" {
			t.Errorf("flag(%q) = %q, want nothing", code, got)
		}
	}
}

func TestEveryCountryHasAFlagFile(t *testing.T) {
	dir := "../../cmd/haproxy-gui/static/flags/"
	for _, c := range isoCountries {
		if _, err := os.Stat(dir + strings.ToLower(c.Code) + ".svg"); err != nil {
			t.Errorf("%s: %v", c.Code, err)
		}
	}
	if _, err := os.Stat(dir + "LICENSE"); err != nil {
		t.Error(err)
	}
}
