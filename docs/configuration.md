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
| `CertsPath` | `/etc/certs` | Relative paths start at the process working directory. |
| `SniSniffer.MaxReadSize` | 4096 bytes | At least 62 bytes for the smallest possible ClientHello carrying SNI. Allow more space for real clients. |
| `SniSniffer.Timeout` | `5s` | A Go duration such as `500ms`. |
| `MaxIdleConns` | 256 | Total idle HTTP or HTTPS origin connections across all backends. |
| `MaxIdleConnsPerHost` | 128 | Idle connections per origin, subject to the total limit. |
| `LogLevel` | `info` | A zap log level. |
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
