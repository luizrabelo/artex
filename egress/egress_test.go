package egress

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func fakeResolver(table map[string][]string) Resolver {
	return func(host string) ([]netip.Addr, error) {
		ips, ok := table[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, s := range ips {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, err
			}
			out = append(out, a)
		}
		return out, nil
	}
}

func TestDecideDomainRules(t *testing.T) {
	entries := []Entry{
		{Kind: "domain", Value: "api.example.com"},
		{Kind: "suffix", Value: ".corp.test"},
		{Kind: "domain", Value: "only8443.test", Port: 8443},
	}
	res := fakeResolver(map[string][]string{
		"api.example.com":    {"93.184.216.34"},
		"deep.sub.corp.test": {"10.0.0.5"},
		"evil.test":          {"8.8.8.8"},
		"only8443.test":      {"8.8.4.4"},
	})
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"api.example.com", 443, true},
		{"api.example.com.", 443, true}, // trailing dot tolerated
		{"deep.sub.corp.test", 443, true},
		{"corp.test", 443, true}, // suffix root itself
		{"evil.test", 443, false},
		{"only8443.test", 8443, true},
		{"only8443.test", 443, false}, // port-scoped approval does not leak
		{"API.EXAMPLE.COM", 443, true},
	}
	for _, c := range cases {
		if got, reason := Decide(entries, c.host, c.port, res); got != c.want {
			t.Errorf("Decide(%q,%d) = %v (%q), want %v", c.host, c.port, got, reason, c.want)
		}
	}
}

func TestDecideIPRulesAndNeverList(t *testing.T) {
	entries := []Entry{
		{Kind: "ip", Value: "203.0.113.7"},
		{Kind: "cidr", Value: "198.51.100.0/24"},
		{Kind: "cidr", Value: "169.254.0.0/16"}, // even an explicit metadata-range approval loses
		{Kind: "ip", Value: "127.0.0.1"},
	}
	res := fakeResolver(nil)
	cases := []struct {
		host string
		want bool
	}{
		{"203.0.113.7", true},
		{"198.51.100.44", true},
		{"198.51.101.44", false},
		{"169.254.169.254", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"fe80::1", false},
		{"0.0.0.0", false},
		{"8.8.8.8", false},
	}
	for _, c := range cases {
		if got, _ := Decide(entries, c.host, 443, res); got != c.want {
			t.Errorf("Decide(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestDecideDomainResolutionChecks(t *testing.T) {
	entries := []Entry{
		{Kind: "suffix", Value: ".example.com"},
		{Kind: "cidr", Value: "203.0.113.0/24"},
	}
	res := fakeResolver(map[string][]string{
		// Approved suffix, but the name resolves to cloud metadata → deny.
		"sneaky.example.com": {"169.254.169.254"},
		// No name approval; every address inside the approved range → allow.
		"range-only.test": {"203.0.113.9"},
		// No name approval; one address outside → deny.
		"mixed.test": {"203.0.113.9", "8.8.8.8"},
		// Domain approval exists; resolution failure doesn't matter.
		"ok.example.com": {},
	})
	if ok, _ := Decide(entries, "sneaky.example.com", 443, res); ok {
		t.Error("metadata-resolving approved domain was allowed")
	}
	if ok, _ := Decide(entries, "range-only.test", 443, res); !ok {
		t.Error("range-covered domain was denied")
	}
	if ok, _ := Decide(entries, "mixed.test", 443, res); ok {
		t.Error("partially-covered domain was allowed")
	}
	// Resolver error without domain approval → fail closed.
	if ok, _ := Decide(entries, "missing.test", 443, res); ok {
		t.Error("unresolvable unapproved domain was allowed")
	}
	// Domain approval with resolver error → allow by name.
	entries2 := []Entry{{Kind: "domain", Value: "down.example.com"}}
	if ok, r := Decide(entries2, "down.example.com", 443, res); !ok {
		t.Errorf("approved domain with resolution failure denied: %s", r)
	}
}

func TestNeverAllowedIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "127.5.0.9", "::1", "169.254.169.254", "fe80::1234", "ff02::1", "224.0.0.1", "0.0.0.0", "::ffff:127.0.0.1"} {
		a := netip.MustParseAddr(s)
		if !NeverAllowedIP(a) {
			t.Errorf("%s should be never-allowed", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "10.0.0.1", "192.168.1.1", "203.0.113.1", "2001:db8::1"} {
		if a := netip.MustParseAddr(s); NeverAllowedIP(a) {
			t.Errorf("%s must be allowed (private lab ranges are operator-approvable)", s)
		}
	}
}

func TestExtractCandidates(t *testing.T) {
	texts := []string{
		"Assess https://portal.corp.example:8443/login and the node 203.0.113.87 plus 198.51.100.0/24",
		"also check db.internal.example at 10.1.2.3:5432, repeat https://portal.corp.example/x",
	}
	got := ExtractCandidates(texts)
	want := []Candidate{
		{Kind: "cidr", Value: "198.51.100.0/24"},
		{Kind: "domain", Value: "db.internal.example"},
		{Kind: "domain", Value: "portal.corp.example"},
		{Kind: "domain", Value: "portal.corp.example", Port: 8443},
		{Kind: "ip", Value: "10.1.2.3"},
		{Kind: "ip", Value: "10.1.2.3", Port: 5432},
		{Kind: "ip", Value: "203.0.113.87"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates:\n got %+v\nwant %+v", got, want)
	}
}
