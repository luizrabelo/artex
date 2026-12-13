package db

import "testing"

// Regression (h-scope-worker-insert-assets-auto-scope-expands-to-root-domain):
// a worker inserting a root_domain asset must NOT gain whole-root task scope
// from its own assertion. Auto-scope for root_domain degrades to the exact
// host; only an explicit AddAgentScope (operator/planner, source agent/manual)
// may record kind=root_domain.
func TestAutoScopeRowNeverWidensToRootDomain(t *testing.T) {
	cases := []struct {
		name       string
		assetType  string
		domain     string
		rawURL     string
		ip         string
		wantKind   string
		wantDomain string
		wantNet    string
		wantOK     bool
	}{
		// The finding's payload: worker asserts a root domain.
		{name: "root_domain degrades to exact host", assetType: "root_domain", domain: "example.com",
			wantKind: "subdomain", wantDomain: "example.com", wantOK: true},
		{name: "root_domain empty domain", assetType: "root_domain", wantOK: false},
		{name: "subdomain exact", assetType: "subdomain", domain: "api.example.com",
			wantKind: "subdomain", wantDomain: "api.example.com", wantOK: true},
		{name: "service by domain", assetType: "service", domain: "api.example.com",
			wantKind: "subdomain", wantDomain: "api.example.com", wantOK: true},
		{name: "endpoint by url host", assetType: "endpoint", rawURL: "https://api.example.com:8443/login",
			wantKind: "subdomain", wantDomain: "api.example.com", wantOK: true},
		{name: "service ip-literal host falls back to ip scope", assetType: "service", domain: "10.0.0.9", ip: "10.0.0.9",
			wantKind: "ip", wantNet: "10.0.0.9/32", wantOK: true},
		{name: "ip v4", assetType: "ip", ip: "203.0.113.7",
			wantKind: "ip", wantNet: "203.0.113.7/32", wantOK: true},
		{name: "ip v6", assetType: "ip", ip: "2001:db8::1",
			wantKind: "ip", wantNet: "2001:db8::1/128", wantOK: true},
		{name: "unknown type implies no scope", assetType: "app", domain: "example.com", wantOK: false},
		{name: "empty asset type", assetType: "", domain: "example.com", wantOK: false},
	}
	for _, tc := range cases {
		ts, ok := autoScopeRow(42, tc.assetType, tc.domain, tc.rawURL, tc.ip)
		if ok != tc.wantOK {
			t.Errorf("%s: ok=%v, want %v (row=%+v)", tc.name, ok, tc.wantOK, ts)
			continue
		}
		if !ok {
			continue
		}
		if ts.Kind == "root_domain" {
			t.Errorf("%s: auto-scope must never record kind=root_domain, got %+v", tc.name, ts)
		}
		if ts.TaskID != 42 || ts.Kind != tc.wantKind || ts.Domain != tc.wantDomain || ts.Net != tc.wantNet {
			t.Errorf("%s: got %+v, want kind=%q domain=%q net=%q", tc.name, ts, tc.wantKind, tc.wantDomain, tc.wantNet)
		}
		if ts.Source != "" {
			t.Errorf("%s: auto-scope row must keep default source (empty), got %q", tc.name, ts.Source)
		}
	}
}
