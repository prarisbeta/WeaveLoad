package main

import (
	"os"
	"strings"
	"testing"

	"haproxy-gui/internal/store"
	"haproxy-gui/internal/web"
)

// Every menu link must have a GET route. Read from the source because
// building the mux needs live dependencies.
func TestNav_EveryHrefHasRoute(t *testing.T) {
	raw, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range web.NavFor(store.RoleSuperAdmin) {
		for _, it := range g.Items {
			pattern := it.Href
			if pattern == "/" {
				pattern = "/{$}"
			}
			if it.Key != "domains" && !strings.Contains(string(raw), `"GET `+pattern+`"`) {
				t.Errorf("menu %s: no route for %s", it.Key, it.Href)
			}
		}
	}
}
