package db

import "testing"

func TestNormalizeEgressValue(t *testing.T) {
	ok := map[string]struct{ kind, in, want string }{
		"domain lower+dot":      {"domain", "API.Example.COM.", "api.example.com"},
		"domain plain":          {"domain", "a-b.c123.test", "a-b.c123.test"},
		"suffix bare":           {"suffix", "example.com", ".example.com"},
		"suffix dotted":         {"suffix", ".example.com", ".example.com"},
		"suffix wildcard style": {"suffix", "*.example.com", ".example.com"},
		"cidr masked":           {"cidr", "198.51.100.77/24", "198.51.100.0/24"},
		"cidr v6":               {"cidr", "2001:db8::dead:beef/32", "2001:db8::/32"},
		"ip canonical":          {"ip", "203.000.113.007", ""}, // leading zeros rejected by netip
		"ip v6":                 {"ip", "2001:0db8::0001", "2001:db8::1"},
		"ip v4-mapped":          {"ip", "::ffff:203.0.113.7", "203.0.113.7"},
	}
	for label, tc := range ok {
		got, err := NormalizeEgressValue(tc.kind, tc.in)
		if tc.want == "" {
			if err == nil {
				t.Errorf("%s: %q(%s) accepted as %q, want error", label, tc.in, tc.kind, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: Normalize(%s,%q) = %q, %v; want %q", label, tc.kind, tc.in, got, err, tc.want)
		}
	}
	bad := map[string][2]string{
		"empty":            {"domain", " "},
		"ip as domain":     {"domain", "203.0.113.7"},
		"domain as ip":     {"ip", "example.com"},
		"bad cidr":         {"cidr", "198.51.100.0/33"},
		"host as cidr":     {"cidr", "example.com/24"},
		"space in domain":  {"domain", "exa mple.com"},
		"underscore":       {"domain", "a_b.example.com"},
		"leading dash":     {"domain", "-bad.example.com"},
		"trailing dash":    {"domain", "bad-.example.com"},
		"empty label":      {"domain", "a..example.com"},
		"suffix is ip":     {"suffix", "203.0.113.7"},
		"unknown kind":     {"host", "example.com"},
		"single label ip6": {"ip", "2001:db8:::1"},
	}
	for label, tc := range bad {
		if got, err := NormalizeEgressValue(tc[0], tc[1]); err == nil {
			t.Errorf("%s: Normalize(%s,%q) = %q, want error", label, tc[0], tc[1], got)
		}
	}
}
