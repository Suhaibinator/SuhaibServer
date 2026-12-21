package backend

import (
	"net/url"
	"reflect"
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
				ce.Write(zap.String("url", u.String()))
			}
			return true
		}
	}

	// Extract the default and the exceptions from MTLSPolicy.
	defaultMTLS := bcfg.MTLSPolicy.Default
	pathSet := sliceToSet(bcfg.MTLSPolicy.Paths)
	querySet := sliceToSet(bcfg.MTLSPolicy.Queries)

	zap.L().Debug("mTLS enabled with policy",
		zap.Bool("defaultMTLS", defaultMTLS),
		zap.Any("pathSet", pathSet),
		zap.Any("querySet", querySet),
	)

	return func(u *url.URL) bool {
		if ce := zap.L().Check(zap.DebugLevel, "Checking mTLS requirement for URL"); ce != nil {
			ce.Write(zap.String("url", u.String()))
		}

		matchesException := false

		// Check path prefixes
		for prefix := range pathSet {
			if strings.HasPrefix(u.Path, prefix) {
				if ce := zap.L().Check(zap.DebugLevel, "URL path has prefix => exception match"); ce != nil {
					ce.Write(
						zap.String("path", u.Path),
						zap.String("prefix", prefix),
					)
				}
				matchesException = true
				break
			}
		}

		// If no path matched, check query params
		if !matchesException && len(querySet) != 0 && u.RawQuery != "" {
			q := u.Query()
			for param := range querySet {
				if q.Has(param) {
					if ce := zap.L().Check(zap.DebugLevel, "URL query has param => exception match"); ce != nil {
						ce.Write(
							zap.Any("query", q),
							zap.String("param", param),
						)
					}
					matchesException = true
					break
				}
			}
		}

		result := defaultMTLS
		if matchesException {
			result = !defaultMTLS
		}

		if ce := zap.L().Check(zap.DebugLevel, "mTLS decision"); ce != nil {
			ce.Write(
				zap.String("url", u.String()),
				zap.Bool("requireMTLS", result),
				zap.Bool("defaultMTLS", defaultMTLS),
				zap.Bool("matchesException", matchesException),
			)
		}
		return result
	}
}

func sliceToSet(items []string) map[string]struct{} {
	zap.L().Debug("Entering sliceToSet", zap.Strings("items", items))
	set := make(map[string]struct{}, len(items))
	for _, v := range items {
		set[v] = struct{}{}
	}
	zap.L().Debug("Exiting sliceToSet", zap.Any("set", set))
	return set
}
