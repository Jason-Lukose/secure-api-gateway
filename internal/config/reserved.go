package config

import "strings"

// ReservedPrefix holds the gateway's own API on every host, so no route may
// claim it or anything below it (T-57).
const ReservedPrefix = "/_gateway"

// Reserved reports whether a path prefix is in the reserved space, read as
// loosely as the router reads it: some backends ignore letter case, ";"
// parameters, and trailing dots and spaces.
func Reserved(prefix string) bool {
	first, _, _ := strings.Cut(strings.TrimPrefix(prefix, "/"), "/")
	first, _, _ = strings.Cut(first, ";")
	// Upper then lower also folds letters with an ASCII twin.
	return strings.ToLower(strings.ToUpper(strings.TrimRight(first, ". "))) == ReservedPrefix[1:]
}
