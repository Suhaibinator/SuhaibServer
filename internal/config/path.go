package config

import (
	"fmt"
	"path"
	"strings"
)

// CanonicalPath reports whether the decoded path p names only itself: it has a
// leading slash and no empty segment, dot segment, backslash or NUL. Origins
// treat these in different ways, so "//admin" or "/x/../admin" may mean "/admin".
func CanonicalPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.ContainsAny(p, "\\\x00") {
		return false
	}
	return p == "/" || path.Clean(p) == strings.TrimSuffix(p, "/")
}

// checkPathPrefix rejects prefixes that no request, or not the intended one,
// can match. Such a rule would do nothing without anybody noticing.
func checkPathPrefix(prefix string) error {
	switch {
	case !strings.HasPrefix(prefix, "/"):
		return fmt.Errorf("%q must start with /", prefix)
	case strings.Contains(prefix, "*"):
		return fmt.Errorf("%q must not contain *: it is a prefix and there are no wildcards", prefix)
	case strings.ContainsAny(prefix, "%?#;"):
		return fmt.Errorf("%q must be a decoded path without %%, ?, # or ;", prefix)
	// The last segment is only the beginning of one: "/." matches "/.git".
	case !CanonicalPath(prefix + "x"), strings.HasSuffix(prefix, "/.."):
		return fmt.Errorf("%q must not contain //, a backslash or . and .. segments", prefix)
	case strings.TrimSpace(prefix) != prefix:
		return fmt.Errorf("%q must not end with a space", prefix)
	}
	return nil
}
