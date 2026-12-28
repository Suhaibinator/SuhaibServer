package hooks

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type Kind string

const (
	OnRequestReceived  Kind = "on_request_received"
	OnRequestCompleted Kind = "on_request_completed"
)

type ClientCert struct {
	Leaf        *x509.Certificate
	Chain       []*x509.Certificate
	Fingerprint string
}

// RequestCtx describes one request. Host and Path are what the client sent.
//
// The proxy only runs hooks for a host that the backend serves, but Host can
// include a port and a trailing dot and is in the client's case. Path is
// decoded and can have empty or dot segments, which the origin may resolve.
//
// ClientIP is the address of the connection, which can be a proxy in front.
// Req has X-Real-Ip and similar headers as the origin gets them, not as an
// untrusted client sent them. X-Forwarded-For is still without ClientIP.
type RequestCtx struct {
	Req        *http.Request
	Host       string
	Path       string
	TraceID    string
	ClientIP   string
	Meta       map[string]string
	ClientCert *ClientCert
}

// ResponseCtx describes one proxied request when the reverse proxy finishes
// copying the response or aborts. Latency includes request hooks and body
// streaming through the final proxy write, but excludes completion hooks and
// downstream network delivery. Upgraded requests complete when proxying ends.
//
// Status and Headers reflect the response sent by the proxy, including a 502
// for an origin failure before headers, or a 504 if the origin took too long. The
// proxy answers 400 or 431 if a request cannot be sent to an origin with HTTP/2,
// and 408 if the client has stopped sending an upload.
// Headers does not show what the HTTP server adds or removes when it sends them,
// such as a missing Date or the Content-Length of a 304.
// After headers, an interrupted transfer keeps the original status and reports
// the failure in Err. Err can wrap the cause, so use errors.Is or errors.As on it.
type ResponseCtx struct {
	ReqCtx  RequestCtx
	Status  int
	Headers http.Header
	Err     error
	Latency time.Duration
}

// RequestHook runs before a request is forwarded. If it returns an error, the
// client gets status 403 and the error is logged.
type RequestHook func(ctx context.Context, rc RequestCtx) error

// CompletionHook runs in the background after the request, so that the client
// does not wait, and possibly at the same time as those of other requests.
// ReqCtx.Req is a copy of the request, so use ReqCtx.Meta or ReqCtx.TraceID to
// recognize one from a request hook. Its body can no longer be read. Its Trailer
// is nil if the upload was not read to the end. The files of a form that a
// request hook has parsed stay until the hooks have ended.
//
// The context of the hook and that of ReqCtx.Req do not end with the request.
// They end once a shutdown has used up its 30 seconds, even if the request, such
// as an open WebSocket, took until then. For a configuration that a reload has
// replaced, the 30 seconds start when its last connection ends.
type CompletionHook func(ctx context.Context, rc ResponseCtx) error

type Registration struct {
	Name     string
	Kind     Kind
	Handler  any
	Priority int
}

// Matcher selects requests. An empty field matches all of them. Host ignores
// case, a port and a trailing dot on either side. PathPrefix is compared with
// Path as it is. The proxy also runs a hook with a PathPrefix if the origin
// could read the path differently, for example "//admin" as "/admin". If request
// hooks change the method, those for the original one still run, also after the
// request.
type Matcher struct {
	Host       string
	PathPrefix string
	Methods    []string
}

// hostname removes a port, the brackets of an IPv6 address and a trailing dot,
// which do not change the host.
func hostname(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	} else if strings.HasPrefix(host, "[") {
		host = strings.TrimSuffix(host[1:], "]")
	}
	return strings.TrimSuffix(host, ".")
}

func (m Matcher) Matches(rc RequestCtx) bool {
	if m.Host != "" && !strings.EqualFold(hostname(m.Host), hostname(rc.Host)) {
		return false
	}
	if m.PathPrefix != "" && !strings.HasPrefix(rc.Path, m.PathPrefix) {
		return false
	}
	if len(m.Methods) > 0 && rc.Req != nil {
		method := strings.ToUpper(rc.Req.Method)
		allowed := false
		for _, mth := range m.Methods {
			if method == strings.ToUpper(mth) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

// ResolvedHook is a hook as configured for a backend. Its context ends after
// Timeout, if set. A handler has to return then, because nothing else can stop
// it. A result without an error that comes later counts as a timeout.
type ResolvedHook struct {
	Registration Registration
	Matcher      Matcher
	Timeout      time.Duration
}

func SortByPriority(hooks []ResolvedHook) {
	sort.SliceStable(hooks, func(i, j int) bool {
		return hooks[i].Registration.Priority < hooks[j].Registration.Priority
	})
}

var (
	regMu     sync.RWMutex
	registry  = make(map[string]Registration)
	errNoName = errors.New("hook name is required")
)

func Register(reg Registration) error {
	if reg.Name == "" {
		return errNoName
	}

	switch reg.Kind {
	case OnRequestReceived:
		if _, ok := reg.Handler.(RequestHook); !ok {
			return errors.New("handler must be RequestHook for on_request_received")
		}
	case OnRequestCompleted:
		if _, ok := reg.Handler.(CompletionHook); !ok {
			return errors.New("handler must be CompletionHook for on_request_completed")
		}
	default:
		return errors.New("unknown hook kind")
	}

	regMu.Lock()
	defer regMu.Unlock()
	if _, exists := registry[reg.Name]; exists {
		return errors.New("hook already registered")
	}
	registry[reg.Name] = reg
	return nil
}

func Lookup(name string) (Registration, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	reg, ok := registry[name]
	return reg, ok
}

func resetRegistryForTesting() {
	regMu.Lock()
	defer regMu.Unlock()
	registry = make(map[string]Registration)
}

// ResetRegistryForTesting clears the registry; meant for use in tests.
func ResetRegistryForTesting() {
	resetRegistryForTesting()
}

func Registered() []Registration {
	regMu.RLock()
	defer regMu.RUnlock()
	res := make([]Registration, 0, len(registry))
	for _, r := range registry {
		res = append(res, r)
	}
	return res
}
