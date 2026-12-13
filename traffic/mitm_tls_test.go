package traffic

import "testing"

// Upstream verification is the default; only the explicit operator opt-in
// disables it (accepting any presented certificate).
func TestMitmSSLInsecureOptIn(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"1", true},
		{"true", true},
		{"TRUE", true},
		{" yes ", true},
		{"banana", false},
	} {
		t.Setenv(mitmSSLInsecureEnv, tc.val)
		if got := mitmSSLInsecure(); got != tc.want {
			t.Errorf("%s=%q -> %v, want %v", mitmSSLInsecureEnv, tc.val, got, tc.want)
		}
	}
}
