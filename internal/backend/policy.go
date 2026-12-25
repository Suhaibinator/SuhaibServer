package backend

import (
	"net/url"
	"reflect"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
)

func noMTLS(_ *url.URL) bool { return false }

var noMTLSPtr = reflect.ValueOf(noMTLS).Pointer()

func (b *Backend) hasNoMTLS() bool {
	return b.UseMTLS == nil || reflect.ValueOf(b.UseMTLS).Pointer() == noMTLSPtr
}

// buildMTLSLogic returns a function that decides whether a given path/query requires mTLS.
// This encapsulates the "default plus exceptions" logic.
func buildMTLSLogic(bcfg config.BackendConfig) func(u *url.URL) bool {
	zap.L().Debug("Entering buildMTLSLogic", zap.Any("backendConfig", bcfg))

	// If mTLS isn’t enabled globally, always return false.
	if !bcfg.MTLSEnabled {
		zap.L().Debug("mTLS not enabled globally; returning false always.")
		return noMTLS
	}

	// If we *are* enabled but have no policy, always return true.
	if bcfg.MTLSPolicy == nil {
		zap.L().Debug("mTLS is enabled but policy is nil; returning true always.")
		return func(u *url.URL) bool {
			if ce := zap.L().Check(zap.DebugLevel, "mTLSLogic => true"); ce != nil {
				ce.Write(zap.String("url", logTarget(u.RequestURI())))
			}
			return true
		}
	}

	// Extract the default and the exceptions from MTLSPolicy.
	defaultMTLS := bcfg.MTLSPolicy.Default
	paths := slices.Clone(bcfg.MTLSPolicy.Paths)
	queries := slices.Clone(bcfg.MTLSPolicy.Queries)
	looseQueries := make([]string, len(queries))
	for i, key := range queries {
		looseQueries[i] = strings.ReplaceAll(looseQueryKey(key), ".", "_")
	}

	zap.L().Debug("mTLS enabled with policy",
		zap.Bool("defaultMTLS", defaultMTLS),
		zap.Strings("paths", paths),
		zap.Strings("queries", queries),
	)

	return func(u *url.URL) bool {
		matchesException, sure := false, true
		if len(paths) != 0 {
			matchesException, sure = matchPath(u, paths)
		}
		// If no path matched, check query params
		if sure && !matchesException && len(queries) != 0 && u.RawQuery != "" {
			matchesException, sure = matchQuery(u.RawQuery, queries, looseQueries)
		}

		// Fail closed. The origin gets the request as the client wrote it, so
		// one that it may read differently needs a certificate in any case.
		result := !sure || matchesException != defaultMTLS

		if ce := zap.L().Check(zap.DebugLevel, "mTLS decision"); ce != nil {
			ce.Write(
				zap.String("url", logTarget(u.RequestURI())),
				zap.Bool("requireMTLS", result),
				zap.Bool("defaultMTLS", defaultMTLS),
				zap.Bool("matchesException", matchesException),
				zap.Bool("ambiguous", !sure),
			)
		}
		return result
	}
}

// matchPath reports whether the path of u starts with one of the prefixes.
// It is not sure if an origin could take the path for another one, or if the
// path matches for origins that ignore case or parameters.
func matchPath(u *url.URL, prefixes []string) (match, sure bool) {
	ambiguous := func(p string) bool { return !config.CanonicalPath(p) || hasEscape(p) }
	// Checked before the other readings are built, which take time and memory.
	if ambiguous(u.Path) {
		return false, false
	}
	readings := []string{u.Path}
	if strings.Contains(u.Path, ";") {
		// Java servers ignore "/;v=1" parameters, before or after decoding.
		decoded, err := url.PathUnescape(withoutPathParams(u.EscapedPath()))
		if err != nil {
			return false, false
		}
		stripped := withoutPathParams(u.Path)
		decoded = withoutPathParams(decoded)
		if ambiguous(stripped) || ambiguous(decoded) {
			return false, false
		}
		readings = append(readings, stripped, decoded)
	}
	// Entries contain no ";", so one that matches here matches every reading.
	for _, prefix := range prefixes {
		if strings.HasPrefix(u.Path, prefix) {
			return true, true
		}
	}
	// Many frameworks ignore case.
	for _, p := range readings {
		for _, prefix := range prefixes {
			if hasPrefixFold(p, prefix) {
				return false, false
			}
		}
	}
	return false, true
}

// hasPrefixFold is strings.HasPrefix without regard to case.
func hasPrefixFold(s, prefix string) bool {
	for _, want := range prefix {
		got, size := utf8.DecodeRuneInString(s)
		if size == 0 || foldRune(got) != foldRune(want) {
			return false
		}
		s = s[size:]
	}
	return true
}

// foldRune returns the same letter for all that some origin could convert into
// each other. The Kelvin sign is a "k" in lower case, a dotless i an "I" in
// upper case.
func foldRune(r rune) rune { return unicode.ToLower(unicode.ToUpper(r)) }

// hasEscape reports whether s, which has been decoded, still contains a
// percent-encoded byte that another proxy or the origin may decode as well.
func hasEscape(s string) bool {
	for i := range len(s) - 2 {
		if s[i] == '%' && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			return true
		}
	}
	return false
}

// withoutPathParams removes everything from ";" to the end of each segment.
func withoutPathParams(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for {
		before, params, _ := strings.Cut(p, ";")
		b.WriteString(before)
		end := strings.IndexByte(params, '/')
		if end < 0 {
			return b.String()
		}
		p = params[end:]
	}
}

// matchQuery reports whether the query has one of the keys. It is not sure if
// the query is invalid, which many origins tolerate, or if a key is one of them
// for some origins. looseKeys are the keys as sameQueryKey expects them.
func matchQuery(rawQuery string, keys, looseKeys []string) (match, sure bool) {
	// Go accepts "#" in a query, but many origins end the query there.
	if strings.Contains(rawQuery, "#") {
		return false, false
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false, false
	}
	for _, key := range keys {
		if query.Has(key) {
			return true, true
		}
	}
	for name := range query {
		if hasEscape(name) {
			return false, false
		}
		loose := looseQueryKey(name)
		for _, key := range looseKeys {
			// Leading punctuation is dropped by some origins and kept by others.
			if sameQueryKey(loose, key) || sameQueryKey(strings.TrimPrefix(loose, "."), key) {
				return false, false
			}
		}
	}
	return false, true
}

// sameQueryKey reports whether some origin could read a query key as one of the
// policy, or as something in it, like "token[x]". Both are results of
// looseQueryKey, but key has "_" in place of ".", because PHP does not tell
// them apart.
func sameQueryKey(name, key string) bool {
	return len(name) >= len(key) && strings.ReplaceAll(name[:len(key)], ".", "_") == key &&
		(len(name) == len(key) || name[len(key)] == '.')
}

// looseQueryKey removes the differences between spellings of a key that origins
// ignore. ASP.NET ignores case. PHP drops leading spaces, turns spaces, dots
// and an unclosed "[" into "_" and ends the name at a NUL. PHP, Rack and Node's
// qs read "token[x]" as part of token. Some origins read "[token]" or "?token"
// as token. So a run of such characters becomes a ".", one of only "_" becomes
// a "_", and neither counts at the end.
func looseQueryKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	var separator byte
	for _, r := range key {
		switch {
		case r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r):
			if separator != 0 {
				b.WriteByte(separator)
				separator = 0
			}
			b.WriteRune(foldRune(r))
		case r != '_':
			separator = '.'
		case separator == 0:
			separator = '_'
		}
	}
	return b.String()
}
