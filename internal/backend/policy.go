package backend

import (
	"net/url"
	"reflect"
	"slices"
	"strings"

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
			matchesException, sure = matchQuery(u.RawQuery, queries)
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
	readings := []string{u.Path}
	if strings.Contains(u.Path, ";") {
		// Java servers ignore "/;v=1" parameters, before or after decoding.
		decoded, err := url.PathUnescape(withoutPathParams(u.EscapedPath()))
		if err != nil {
			return false, false
		}
		readings = append(readings, withoutPathParams(u.Path), decoded)
	}
	for _, p := range readings {
		if !config.CanonicalPath(p) || hasEscape(p) {
			return false, false
		}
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
			if len(p) >= len(prefix) && strings.EqualFold(p[:len(prefix)], prefix) {
				return false, false
			}
		}
	}
	return false, true
}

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
	segments := strings.Split(p, "/")
	for i, segment := range segments {
		segments[i], _, _ = strings.Cut(segment, ";")
	}
	return strings.Join(segments, "/")
}

// matchQuery reports whether the query has one of the keys. It is not sure if
// the query is invalid, which many origins tolerate, or if a key differs from
// one of them only in ways that some origins ignore.
func matchQuery(rawQuery string, keys []string) (match, sure bool) {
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
		for _, key := range keys {
			if sameQueryKey(name, key) {
				return false, false
			}
		}
	}
	return false, true
}

// sameQueryKey reports whether some origin could read name as key. ASP.NET
// ignores case. PHP drops leading spaces, turns spaces and dots into "_" and
// ends the name at a NUL. PHP, Rack and Node's qs read "token[]" as token, and
// some of them "[token]" as well.
func sameQueryKey(name, key string) bool {
	rest, ok := strings.CutPrefix(looseQueryKey(name), looseQueryKey(key))
	return ok && (rest == "" || strings.IndexByte("[]\x00", rest[0]) >= 0)
}

var queryKeySeparators = strings.NewReplacer(" ", "_", ".", "_")

func looseQueryKey(key string) string {
	return strings.ToLower(queryKeySeparators.Replace(strings.TrimLeft(key, " []")))
}
