# Check a configuration before starting SuhaibServer

```sh
suhaibserver --validate ./config.yaml
```

The command reads one YAML or JSON document, applies startup defaults, checks
backend and hook settings and loads the configured certificate and key files.
A successful check exits with status 0. An invalid configuration prints the
reason to standard error and exits with a nonzero status. Validation opens no
listeners and makes no origin connections, so port availability and origin
reachability still need to be checked at deployment.

For custom hooks, register the Go handlers before calling
`server.ValidateFile(path)` in the same binary that serves traffic. The stock
CLI cannot resolve hook handlers from an embedding application.

## Defaults

| Setting | Default | Constraints |
| --- | --- | --- |
| `HttpPort` | `"80"` | 0–65535 |
| `HttpsPort` | `"443"` | 0–65535 |
| `ReusePort` | `false` | Linux only. Incompatible with ACME. |
| `CertsPath` | `/etc/certs` | Relative paths start at the process working directory. |
| `SniSniffer.MaxReadSize` | 4096 bytes | At least 62 bytes for the smallest possible ClientHello carrying SNI. Allow more space for real clients. |
| `SniSniffer.Timeout` | `5s` | A Go duration such as `500ms`. |
| `MaxIdleConns` | 256 | Idle HTTP or HTTPS origin connections in the shared pool across all backends. |
| `MaxIdleConnsPerHost` | 128 | Idle connections per origin, subject to the total limit. |
| `LogLevel` | `info` | A zap log level. |
| `DirectHTTPMaxIdle` | 0 | Additional idle connections per backend for direct HTTP forwarding. |
| `OriginScheme` | `http` | `http` or `https`. Only used when terminating TLS. |

Setting either sniffer field to zero selects its default. Listener port
`"0"` lets the OS choose an ephemeral port. Other listener ports must differ.
An origin requires a host and port in the range 1–65535. Omit URL schemes,
paths and ports from `OriginServer`.

## Origin connection reuse

`MaxIdleConns` and `MaxIdleConnsPerHost` are top-level settings. Zero selects
the default and negative values are rejected. Higher limits can reduce
reconnects between bursts of traffic at the cost of more open sockets. The
limits apply to idle connections only. They do not cap active requests or
affect raw TCP tunnels.

All TLS-terminating backends and their HTTP health checks share one pool per
configuration. A reload starts a new pool. Existing sessions continue on the
old one until they drain, when its idle connections are closed. Account for
both pools when sizing file descriptor limits.

## Direct HTTP forwarding

For workloads dominated by small responses from one HTTP origin, try setting
`DirectHTTPMaxIdle` on that backend. Compare CPU, latency and throughput with
the default of zero before deploying. A positive value requires TLS termination
and a single plain HTTP origin. Combining it with `Origins`, `Routes`, an HTTPS
origin or TCP pass-through fails validation. Negative values are invalid.

```yaml
Backends:
  - Hostname: api.example.com
    TerminateTLS: true
    TlsCertFile: api.crt
    TlsKeyFile: api.key
    OriginServer: api.internal
    OriginPort: "8080"
    DirectHTTPMaxIdle: 32
```

Clients can use any enabled HTTP version. For eligible bodyless GET and HEAD
requests, one goroutine writes the request and reads the HTTP/1.1 response on
an exclusively held origin connection. This lets the server reuse temporary
request and header storage after forwarding finishes. A reused socket that
fails before any response bytes arrive can be retried once on a new connection.
Streaming responses and trailers use Go's regular response handling without
sending a second request. An origin response header of `Connection:
keep-alive`, which nginx and most HTTP/1.1 servers send, is dropped in place;
any other `Connection` value takes the regular path.

On an eligible backend, the server also runs HTTP/2 connections itself
instead of handing them to Go's HTTP/2 server. Each connection allows 250
concurrent streams, advertises 1 MiB stream and connection receive windows
and limits request header lists to 1 MiB and 500 fields, the same limits
Go's server uses.
Requests the direct path does not handle, such as uploads, run the regular
proxy handler on the same connection, with the same request and response
behavior as Go's HTTP/2 server. Bursts of streams the client resets
immediately are limited, and a connection that keeps opening streams beyond
the limit is closed with `ENHANCE_YOUR_CALM`. A client that sends control
frames without reading the replies is disconnected once 10,000 are waiting.

A GET without `Accept-Encoding` or `Range` is sent to the origin with
`Accept-Encoding: gzip`, and a gzip response is decompressed for the client,
as on the standard path.

The standard proxy still handles uploads, upgrades and requests with
hop-by-hop headers or an existing `X-Forwarded-For`. Request or
completion hooks, metrics, an applicable environment proxy or a custom proxy
selector also keep forwarding on the standard path. Direct reuse requires TCP
socket checks available on Linux, macOS, DragonFly BSD, FreeBSD, NetBSD and
OpenBSD. Other platforms use the standard proxy.

Each process can retain up to `DirectHTTPMaxIdle` extra idle sockets for
each enabled backend, in addition to the shared pool limits. Each socket
holds read and write buffers and uses one file descriptor. Idle timeout comes
from the shared transport. A reload creates new pools and closes retired
pools after their TCP and HTTP/3 sessions drain. Allow capacity for both
generations during a reload.

## Multiple Linux workers

To distribute incoming connections across processes, set `ReusePort: true`
at the top level. Run multiple copies of the server under a process
supervisor with the same effective user ID, fixed public ports, certificates
and routing policies. The server does not spawn additional processes.
[Linux SO_REUSEPORT](https://man7.org/linux/man-pages/man7/socket.7.html)
applies to the HTTP and HTTPS TCP sockets and the optional HTTP/3 UDP socket.
A persistent connection stays on one worker, so distribution can be uneven.

For a two-core host, try two processes with `GOMAXPROCS=1` each. Measure
throughput, tail latency and memory before deploying. Raising `GOGC` (for
example to `300`) trades more memory for less frequent garbage collection.
See the [Go garbage collector guide](https://go.dev/doc/gc-guide#GOGC).

Each worker has its own heap, origin pool, health checks and metrics.
Leave `MetricsAddr` empty or assign a distinct address per worker. Use
externally managed certificates because ACME challenges need process-local
state. [Reload](reload.md) every worker when changing configuration. Changes
to `ReusePort` require a restart.

With HTTP/3, a change in client address or port, or adding or removing a
worker, can send packets to a worker lacking that connection's QUIC state.
Use a single process if sessions must survive client address changes.
Drain HTTP/3 connections before changing the worker set.

## TCP pass-through

By default, tunnels use buffered copying. For backends carrying large
transfers, try enabling Linux TCP splice to reduce CPU spent copying data
between sockets. Small requests can cost more CPU with splice enabled.
Measure your workload before switching.

```yaml
Backends:
  - Hostname: files.example.com
    TerminateTLS: false
    TCPSplice: true
    OriginServer: files.internal
    OriginPort: "443"
```

`TCPSplice: true` requires `TerminateTLS: false`. On Linux, budget four extra
file descriptors per active tunnel for two pipes. Go may retain idle pipes
for reuse after connections close. On other operating systems, Go falls
back to ordinary copying.

## Migrating existing files

Configuration field names are case-sensitive. Unknown or duplicate keys that
previously went unnoticed can now stop startup. Run validation before
upgrading. Use these spellings in both YAML and JSON.

| Earlier example spelling | Supported spelling |
| --- | --- |
| `hostname` | `Hostname` |
| `MTLSEnabled` | `MtlsEnabled` |
| `MTLSPolicy` | `MtlsPolicy` |
| `default`, `paths`, `queries` in a policy | `Default`, `Paths`, `Queries` |
| `TLSCertFile`, `TLSKeyFile` | `TlsCertFile`, `TlsKeyFile` |

Keep hook fields such as `name`, `kind`, `match` and `on_request_received`
lowercase. Remove HTTP hooks and local certificate options from raw TCP
backends. For TLS termination, supply the server certificate and key. For
mTLS, also enable `MtlsEnabled` and supply `RootCAFile`. Relative certificate
filenames are resolved under `CertsPath`.

Entries in `MtlsPolicy` and a hook's `match` are checked as well. Earlier
versions accepted entries that could never match, which left the backend open
although `MtlsEnabled` was set. `Paths` and `path_prefix` must start with `/`,
be decoded, contain no `%`, `?`, `#`, `;`, `*`, backslash or `//`, and have no
`.` or `..` segments. A final `/.` is allowed because it matches names such as
`/.git`. A hook's `host` is a single hostname, optionally with a port, which is
ignored. `Queries` lists names only, such as `token` instead of `token=1`, and
`list` instead of `list[]` or `list[a]`. A policy needs `Default: true` or at
least one entry. Omit `MtlsPolicy` to require a certificate for every request.
See [mTLS policies](../README.md#mtls-policies) for how entries are matched.

## Embed from Go

Applications can construct a `server.Config` and call `server.Validate(cfg)`
or `server.Run(ctx, cfg)` directly. Validation and startup apply defaults to a
copy. The file-based equivalents are `server.ValidateFile(path)` and
`server.RunWithConfigFile(ctx, path)`.

The server clones Go's default HTTP transport for each pool, preserving
proxy and HTTP/2 settings. If your application replaces `http.DefaultTransport`
with a different implementation of `http.RoundTripper`, it retains control
of pooling and the two idle connection settings have no effect.

The [standalone Go example](../server/testdata/embed/main.go) registers an
audit hook, constructs a terminating backend and supports a validation-only
mode. Supply the named certificate files or adjust `CertsPath` before running
it. The integration test builds this example in a separate module that only
imports public packages.
