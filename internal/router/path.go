package router

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxDecodes bounds how many layers of percent-encoding are examined. A path
// encoded more deeply is rejected, which also stops a long "%252525..." path
// from costing quadratic time.
const maxDecodes = 4

// readings returns path followed by each further percent-decoding of it, which
// is every way a backend might read it. ok is false if any reading is unsafe.
func readings(path string) (all []string, ok bool) {
	for range maxDecodes + 1 {
		if !safePath(path) {
			return nil, false
		}
		all = append(all, path)
		next := decodeOnce(path)
		if next == path {
			return all, true
		}
		path = next
	}
	return nil, false
}

// loosely rewrites path the way a lenient backend may compare it: some ignore
// letter case, and Windows drops trailing dots and spaces from each segment.
// Upper then lower also folds letters with an ASCII twin, such as the Kelvin
// sign and the long s.
func loosely(path string) string {
	segments := strings.Split(path, "/")
	for i := range segments {
		segments[i] = strings.TrimRight(segments[i], ". ")
	}
	return strings.ToLower(strings.ToUpper(strings.Join(segments, "/")))
}

// safePath rejects anything that servers are known to interpret differently.
//
// ";" parameters are allowed on ordinary segments, but not on a segment that is
// empty, "." or ".." without them: a server that strips parameters would turn
// "/a/..;x/b" into "/a/../b". The same goes for dots followed by a space,
// which a server that trims spaces would read as "." or "..".
func safePath(path string) bool {
	// Invalid UTF-8 includes overlong forms of "." and "/".
	if !strings.HasPrefix(path, "/") || !utf8.ValidString(path) {
		return false
	}
	if strings.ContainsFunc(path, func(c rune) bool { return c == '\\' || unicode.IsControl(c) }) {
		return false
	}
	lower := strings.ToLower(path)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return false
	}
	segments := strings.Split(path[1:], "/")
	for i, segment := range segments {
		name, _, _ := strings.Cut(segment, ";")
		trailingSlash := segment == "" && i == len(segments)-1
		spacedDots := strings.Contains(name, " ") && strings.Trim(name, ". ") == ""
		if name == "." || name == ".." || spacedDots || (name == "" && !trailingSlash) {
			return false
		}
	}
	return true
}

// decodeOnce decodes every valid %XX and leaves any other "%" as it is, so that
// a literal percent sign does not stop the rest from being examined.
func decodeOnce(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if b, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(b))
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// stripParams removes ";..." from every segment.
func stripParams(path string) string {
	if !strings.Contains(path, ";") {
		return path
	}
	segments := strings.Split(path, "/")
	for i := range segments {
		segments[i], _, _ = strings.Cut(segments[i], ";")
	}
	return strings.Join(segments, "/")
}
