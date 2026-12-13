package db

import (
	"strings"
	"testing"
)

func TestValidateUsernameShape(t *testing.T) {
	valid := []string{"ARTEX", "alice", "a", "op-1_2.3", strings.Repeat("x", 64)}
	for _, u := range valid {
		if err := ValidateUsernameShape(u); err != nil {
			t.Errorf("valid username %q rejected: %v", u, err)
		}
	}
	invalid := []string{"", strings.Repeat("x", 65), "has space", "tab\tname", "nl\nname", "bell\x07name"}
	for _, u := range invalid {
		if err := ValidateUsernameShape(u); err == nil {
			t.Errorf("invalid username %q accepted", u)
		}
	}
}
