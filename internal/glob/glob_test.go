package glob

import "testing"

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true},
		{"*", "anything/at.all", true},
		{"search", "search", true},
		{"search", "search2", false},
		{"get_*", "get_user", true},
		{"get_*", "get_", true},
		{"get_*", "forget_user", false},
		{"*_delete", "bulk_delete", true},
		{"*_delete", "bulk_delete_all", false},
		{"a*b*c", "a-b-b-c", true},
		{"a*b*c", "a-c", false},
		{"github/*", "github/issues/list", true},
		{"tool?", "tool1", true},
		{"tool?", "tool", false},
		{"tool?", "tool12", false},
		{"", "", true},
		{"", "x", false},
		{"**", "x", true},
		{"[a]", "a", false},
		{"[a]", "[a]", true},
	}
	for _, tt := range tests {
		if got := Match(tt.pattern, tt.s); got != tt.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tt.pattern, tt.s, got, tt.want)
		}
	}
}
