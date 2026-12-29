package web

import (
	"fmt"
	"strings"
)

// formatNum writes a count with "." between thousands, the Indonesian way.
// Floats are counts too (WAF metrics), so they lose their fraction.
func formatNum(v any) string {
	s := fmt.Sprint(v)
	if f, ok := v.(float64); ok {
		s = fmt.Sprintf("%.0f", f)
	}
	digits := strings.TrimPrefix(s, "-")
	if strings.Trim(digits, "0123456789") != "" {
		return s
	}
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "." + digits[i:]
	}
	return s[:len(s)-len(strings.TrimPrefix(s, "-"))] + digits
}
