package db

import "testing"

func i64p(v int64) *int64 { return &v }

// Regression (h-scope-agent-self-widens-task-scope-without-operator-confirmation):
// an agent-originated declaration (AddAgentScope source="agent") may establish
// the initial scope or repeat authorized values, but must never widen the
// task's authorization edge on its own assertion. Pure predicate under test.
func TestScopeCovered(t *testing.T) {
	sub := func(d string) TaskScope { return TaskScope{Kind: "subdomain", Domain: d} }
	root := func(d string) TaskScope { return TaskScope{Kind: "root_domain", Domain: d} }
	comp := func(id int64) TaskScope { return TaskScope{Kind: "company", CompanyID: i64p(id)} }

	cases := []struct {
		name     string
		existing []TaskScope
		cand     TaskScope
		want     bool
	}{
		// Bootstrap: first declaration establishes scope from the objective...
		{name: "bootstrap root_domain allowed", existing: nil, cand: root("example.com"), want: true},
		{name: "bootstrap subdomain allowed", existing: nil, cand: sub("api.example.com"), want: true},
		{name: "bootstrap ip allowed", existing: nil, cand: TaskScope{Kind: "ip", Net: "10.0.0.5/32"}, want: true},
		// ...except company-wide scope, which never originates from an agent.
		{name: "bootstrap company rejected", existing: nil, cand: comp(7), want: false},

		// The finding's payloads against an existing narrow scope:
		{name: "payload: company widening rejected",
			existing: []TaskScope{sub("alvo.example.com")}, cand: comp(7), want: false},
		{name: "payload: root widening over subdomain rejected",
			existing: []TaskScope{sub("alvo.example.com")}, cand: root("example.com"), want: false},
		{name: "payload: unrelated root rejected",
			existing: []TaskScope{sub("alvo.example.com")}, cand: root("dominio-inteiro.example"), want: false},

		// Already-authorized values repeat freely:
		{name: "same subdomain covered",
			existing: []TaskScope{sub("api.example.com")}, cand: sub("api.example.com"), want: true},
		{name: "subdomain under authorized root covered",
			existing: []TaskScope{root("example.com")}, cand: sub("api.example.com"), want: true},
		{name: "the root itself as exact host covered",
			existing: []TaskScope{root("example.com")}, cand: sub("example.com"), want: true},
		{name: "same root covered",
			existing: []TaskScope{root("example.com")}, cand: root("example.com"), want: true},
		{name: "sibling subdomain not covered by subdomain row",
			existing: []TaskScope{sub("api.example.com")}, cand: sub("db.example.com"), want: false},
		{name: "lookalike suffix without dot boundary not covered",
			existing: []TaskScope{root("example.com")}, cand: sub("evilexample.com"), want: false},

		// Networks: containment with prefix-length discipline.
		{name: "ip inside authorized cidr covered",
			existing: []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}}, cand: TaskScope{Kind: "ip", Net: "10.0.0.5/32"}, want: true},
		{name: "ip outside authorized cidr rejected",
			existing: []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}}, cand: TaskScope{Kind: "ip", Net: "10.0.1.5/32"}, want: false},
		{name: "narrower cidr covered",
			existing: []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}}, cand: TaskScope{Kind: "cidr", Net: "10.0.0.128/25"}, want: true},
		{name: "wider cidr rejected",
			existing: []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}}, cand: TaskScope{Kind: "cidr", Net: "10.0.0.0/23"}, want: false},

		// Company: only the identical company is covered; a company row does
		// not silently cover arbitrary candidate domains/networks in Go.
		{name: "same company covered",
			existing: []TaskScope{comp(7)}, cand: comp(7), want: true},
		{name: "different company rejected",
			existing: []TaskScope{comp(7)}, cand: comp(8), want: false},
		{name: "company row does not cover candidate root (conservative)",
			existing: []TaskScope{comp(7)}, cand: root("example.com"), want: false},

		// Free-form kinds: identity only.
		{name: "same icp covered",
			existing: []TaskScope{{Kind: "icp", Value: "ICP-1"}}, cand: TaskScope{Kind: "icp", Value: "ICP-1"}, want: true},
		{name: "different icp rejected",
			existing: []TaskScope{{Kind: "icp", Value: "ICP-1"}}, cand: TaskScope{Kind: "icp", Value: "ICP-2"}, want: false},
		{name: "same keyword covered",
			existing: []TaskScope{{Kind: "keyword", Value: "acme"}}, cand: TaskScope{Kind: "keyword", Value: "acme"}, want: true},
	}
	for _, tc := range cases {
		if got := scopeCovered(tc.existing, tc.cand); got != tc.want {
			t.Errorf("%s: scopeCovered(existing=%v, cand=%+v) = %v, want %v", tc.name, tc.existing, tc.cand, got, tc.want)
		}
	}
}
