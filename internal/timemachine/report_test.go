package timemachine

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

type facts struct{ bad string }

func (f facts) Suspicious(ip string) bool { return ip == f.bad }
func (f facts) Country(string) string     { return "ID" }

func TestLikelyCustomer(t *testing.T) {
	cases := []struct {
		name       string
		total, ok  int
		suspicious bool
		want       bool
	}{
		{"nine requests", 9, 9, false, false},
		{"ten, eight fine", 10, 8, false, true},
		{"ten, seven fine", 10, 7, false, false},
		{"suspicious", 10, 10, true, false},
	}
	for _, c := range cases {
		var reqs []Request
		for i := 0; i < c.total; i++ {
			r := req("192.0.2.1", time.Duration(i)*time.Second)
			if i >= c.ok {
				r.Status = 404
			}
			reqs = append(reqs, r)
		}
		f := facts{}
		if c.suspicious {
			f.bad = "192.0.2.1"
		}
		refused := make([]bool, len(reqs))
		refused[0] = true
		got := Summarize(reqs, Verdicts{Refused: refused}, 0, f)
		if len(got.Top) != 1 || got.Top[0].LikelyCustomer != c.want {
			t.Errorf("%s: %+v", c.name, got.Top)
		}
		if got.Customers != map[bool]int{true: 1, false: 0}[c.want] {
			t.Errorf("%s: customers %d", c.name, got.Customers)
		}
	}
}

func TestTopCappedAndOrdered(t *testing.T) {
	var reqs []Request
	var refused []bool
	for i := 0; i < 150; i++ {
		for j := 0; j <= i; j++ {
			reqs = append(reqs, req(fmt.Sprintf("10.0.%d.%d", i/250, i%250), 0))
			refused = append(refused, true)
		}
	}
	got := Summarize(reqs, Verdicts{Refused: refused}, 3, facts{})
	if len(got.Top) != 100 || got.Top[0].Refused != 150 || got.Top[99].Refused != 51 || got.RefusedIPs != 150 || got.Unassessed != 3 {
		t.Fatalf("top=%d first=%+v ips=%d", len(got.Top), got.Top[0], got.RefusedIPs)
	}
}

func TestHours(t *testing.T) {
	reqs := []Request{req("192.0.2.1", 0), req("192.0.2.1", time.Minute), req("192.0.2.1", time.Hour)}
	got := Summarize(reqs, Verdicts{Refused: []bool{false, true, false}}, 0, facts{})
	if len(got.Hours) != 2 || got.Hours[0].Passed != 1 || got.Hours[0].Refused != 1 || got.Hours[1].Passed != 1 || got.Assessed != 3 {
		t.Fatalf("%+v", got.Hours)
	}
}

func TestAccuracy(t *testing.T) {
	reqs := []Request{req("192.0.2.1", 0), req("192.0.2.3", 0)}
	v := Verdicts{Refused: []bool{true, true}}
	logged := map[netip.Addr]int{netip.MustParseAddr("192.0.2.1"): 2, netip.MustParseAddr("192.0.2.2"): 1}
	got := CompareAccuracy(reqs, v, logged)
	if got == nil || got.Matched != 1 || got.Missed != 1 || got.Extra != 1 || got.Logged != 3 || got.Simulated != 2 {
		t.Fatalf("%+v", got)
	}
	if CompareAccuracy(reqs, v, nil) != nil {
		t.Fatal("no logged 429 must give nil")
	}
}
