// Package glob implements the one wildcard syntax used across mcpwho, in
// policy rules and in report filters.
package glob

// Match reports whether s matches pattern, where '*' matches any run of
// characters (including none, and including '/') and '?' matches exactly one
// byte. There is no escaping: tool and client names are matched literally
// otherwise.
func Match(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
