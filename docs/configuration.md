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
| `LogLevel` | `info` | A zap log level. |
| `OriginScheme` | `http` | `http` or `https`. Only used when terminating TLS. |

Setting either sniffer field to zero selects its default. Listener port
`"0"` lets the OS choose an ephemeral port. Other listener ports must differ.
An origin requires a host and port in the range 1–65535. Omit URL schemes,
paths and ports from `OriginServer`.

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

The [standalone Go example](../server/testdata/embed/main.go) registers an
audit hook, constructs a terminating backend and supports a validation-only
mode. Supply the named certificate files or adjust `CertsPath` before running
it. The integration test builds this example in a separate module that only
imports public packages.
