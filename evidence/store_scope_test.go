package evidence

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The bind authorization edge: only traffic whose captured host lies inside
// the finding task's scope may be copied into that task's finding. Traffic
// has no owning task recorded, so scope membership is the check.
func TestHostInTaskScope(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "root_domain", Domain: "Example.COM"},
		{Kind: "subdomain", Domain: "api.other.test"},
		{Kind: "ip", Net: "203.0.113.0/24"},
		{Kind: "company", CompanyID: ptrI64(7)},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"www.example.com", true},
		{"deep.www.example.com", true},
		{"EXAMPLE.com.", true},     // case + root dot normalized
		{"example.com:8443", true}, // port stripped
		{"evilexample.com", false},
		{"example.com.evil.test", false},
		{"api.other.test", true},    // exact subdomain row
		{"x.api.other.test", false}, // subdomain row is exact-host only
		{"203.0.113.9", true},
		{"203.0.114.9", false},
		{"other.test", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := hostInTaskScope(tc.host, scopes); got != tc.want {
			t.Errorf("hostInTaskScope(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
	if hostInTaskScope("example.com", nil) {
		t.Error("empty scope must not authorize any host")
	}
}

func ptrI64(v int64) *int64 { return &v }
