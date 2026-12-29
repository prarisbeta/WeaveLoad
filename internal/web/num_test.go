package web

import "testing"

func TestFormatNum(t *testing.T) {
	for in, want := range map[any]string{
		0: "0", 999: "999", 1000: "1.000", 83578: "83.578", 1234567: "1.234.567", -4500: "-4.500",
		uint64(38573): "38.573", float64(22995): "22.995", "x": "x",
	} {
		if got := formatNum(in); got != want {
			t.Errorf("formatNum(%v) = %q, want %q", in, got, want)
		}
	}
}
