# Check a configuration before starting SuhaibServer

```sh
suhaibserver --validate ./config.yaml
```

The command reads one YAML or JSON document, applies startup defaults, checks
backend and hook settings and loads the configured certificate and key files.
A successful check exits with status 0. An invalid configuration prints the
reason to standard error and exits with a nonzero status. Validation opens no
listeners and makes no origin connections, so port availability and origin
reachability still need to be checked at deployment. Run it as the user of the
server. It also fails if this user may not read a file or, with
[ACME](acme.md), write to `CacheDir`.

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
| `SniSniffer.MaxReadSize` | 16384 bytes | At least 62 bytes for the smallest possible ClientHello carrying SNI. Real clients need more, above all to resume an mTLS session, because the ticket holds their certificate chain. |
| `SniSniffer.Timeout` | `5s` | Time for the whole ClientHello. A Go duration such as `500ms`. |
| `ClientIdleTimeout` | `2m` | Time without a request on an HTTP/1.1 or HTTP/2 connection. See [client timeouts](#client-timeouts). |
| `ClientStallTimeout` | `5m` | Time that a client may leave response data waiting. |
| `HTTP2UploadWindow` | 4194304 bytes | 1048576–2147483647. See [HTTP/2 uploads](#http2-uploads). |
| `OriginResponseTimeout` | none | Time that an origin may take to start its response. See [origin response timeout](#origin-response-timeout). |
| `MaxIdleConns` | 256 | Idle HTTP or HTTPS origin connections in the shared pool across all backends. |
| `MaxIdleConnsPerHost` | 128 | Idle connections per origin, subject to the total limit. |
| `TrustedProxies` | none | IP addresses and prefixes of [proxies in front](#behind-another-proxy-or-a-cdn). |
| `LogLevel` | `info` | A zap log level. See [logging](#logging). |
| `DirectHTTPMaxIdle` | 0 | Additional idle connections per backend for direct HTTP forwarding. |
| `OriginScheme` | `http` | `http` or `https`. Only used when terminating TLS. |

Setting a sniffer field or a client timeout to zero selects its default. To
have no client timeout in practice, set a very long one, such as `8760h`.
Listener port `"0"` lets the OS choose an ephemeral port. Other listener ports
must differ. An origin requires a host and port in the range 1–65535. Omit URL
schemes, paths and ports from `OriginServer`. Unlike `Hostname`, it can contain
underscores, as in the service names of Docker Compose.

## Logging

The server writes its log to standard error as JSON. When something goes wrong,
clients only get a fixed text such as `Bad Gateway`. The reason, which can name
internal addresses, is in the log:

| Message | Level | Meaning |
| --- | --- | --- |
| `Request to the origin failed` | `warn` | The client got status 502 or 504. |
| `Response from the origin was cut short` | `warn` | The origin failed after it had started its response, so the client got only a part. |
| `Connection to the origin failed` | `warn` | The proxy closed a client's TCP pass-through connection. |
| `Origin is unavailable`, `Origin is available again` | `warn`, `info` | The state of a [pool member](origins.md#health-and-failure) has changed. |
| `request hook blocked request` | `warn` | The client got status 403. |
| `TLS handshake failed` | `info` | Often caused by clients, for example if they do not trust the certificate. With [ACME](acme.md), it can also say why there is no certificate. Failed HTTP/3 handshakes are not logged. |

For each backend, the server logs at most five of the first three messages in ten
seconds, so that an outage does not flood the log. The field `omitted` says how
many it has left out since the last one. In the [metrics](metrics.md),
`suhaibserver_origin_errors_total` counts every failed request and connection,
but not responses that were cut short.

Logged URLs contain the names of query parameters but not their values, for
example `/reset?token=***`. Paths are logged as they are. Anything beyond 256
characters is left out. The reason for an origin failure can quote what the
origin has sent, so it is cut after 1024 characters.

## Client timeouts

Connections cost file descriptors and memory, and unfinished responses hold
connections to the origin. These limits stop clients from keeping them without
using them. A [reload](reload.md) applies changes to new connections.

- `ClientIdleTimeout` closes HTTP/1.1 and HTTP/2 connections that have no
  request in progress. If a load balancer or another proxy connects to
  SuhaibServer, set it higher than the time for which that proxy keeps idle
  connections. Otherwise, requests can fail now and then because the connection
  closes just as they are sent.

  The time starts when the server has passed the last response to the operating
  system, which can hold several megabytes for a slow client. On Linux, the
  server then waits for the client to receive the rest, as long as some of it
  moves within `ClientStallTimeout`. On other systems, an HTTP/2 client that needs
  longer than `ClientIdleTimeout` for the rest can lose it.
- `ClientStallTimeout` applies while response data waits for a client that takes
  none of it. If the client has stopped reading, the connection closes. Over
  HTTP/2 and HTTP/3, a client can also hold back a single response, and only
  that response ends. It does not end while the client keeps taking data of
  another response of more than 4 KB on the same connection, because that one
  may just go first. [Direct HTTP forwarding](#direct-http-forwarding) over
  HTTP/2 can tell the difference and spares only responses that wait for others.

  Clients can take in megabytes and then report nothing while they read these, so
  a slow one looks the same as one that has stalled. The time is therefore longer by
  one second for each 8 KB that the client may have yet to read, and by at most six
  times the setting. With the default, a client that takes nothing at all has 5
  minutes, and one that stops after 14 MB or more can have up to 35. Where the
  server cannot tell how much the client has read, everything that it has sent
  counts.

  Raise the setting for clients that pause downloads for longer, such as media
  players or a restore that reads from the network. Up to 16 KB must get through
  within this time, so less than a minute can cut off very slow connections.

  Also raise it if a proxy in front of SuhaibServer buffers large downloads for slow
  clients. nginx by default stores up to 1 GB of a response in a file and then reads
  nothing until its client has taken that. With the default of `5m`, a client that
  downloads more than this needs about 0.5 MB per second, or the download is cut off.
  A smaller `proxy_max_temp_file_size` in nginx also helps: with `64m`, 32 KB per
  second are enough.

Neither limits the total time. Event streams, WebSockets and gRPC streams can be
quiet for any time, and long downloads continue as long as the client reads. Some
that are very slow can still be cut off:

- The client accepts megabytes in advance and reads less than 8 KB per second. It
  has to be faster if it accepts more than 16 MB, like the proxies above, or if
  `ClientStallTimeout` is lower than the default. With `1m`, a client that accepts
  10 MB in advance can need 25 KB per second.
- Over HTTP/2 and HTTP/3, a slow download holds up other responses on its
  connection, because the client accepts nothing more before it has read some of it.
  Without direct HTTP forwarding, those that wait can end after
  `ClientStallTimeout`.

TCP pass-through has no such limits.

Some limits are fixed. A TLS handshake and an HTTP/1.1 request header have 10
seconds each. An HTTP/3 connection closes after a minute without requests, or
after 30 seconds if nothing arrives at all. A client that has not read all of its
last response within that minute can lose the rest, and so can a slow one that
neither reports what it has read nor sends PINGs for 30 seconds.

Request bodies have no limit, because uploads and gRPC streams can pause. A
client can also stay within all limits by reading a little from time to time. To
protect a public server from clients that do this on purpose, limit the
connections per client address in the firewall, for example with the `connlimit`
match of iptables, or in a load balancer. Many users can share one address, so
allow for more than one client needs.

## Origin response timeout

By default, a request waits for as long as the origin takes, because the proxy
cannot know which requests are meant to be slow. If an origin hangs, its
requests pile up until the clients leave. Set a limit to end them.

```yaml
OriginResponseTimeout: 60s
```

This top-level setting applies to all TLS-terminating backends. The time starts
once the whole request has been sent, so slow uploads do not count. An upload
that the origin stops reading is not ended either. The time ends with the
response header, so downloads and event streams can take any time after it.
When it runs out, the client gets status 504, and the request is not sent again.
In a [pool](origins.md#health-and-failure), the member is also set aside.

Choose a value above the slowest response that you expect, and below the time
after which clients give up. 60 seconds suits most web applications. Allow for
long polling, reports that take minutes, and gRPC servers that send their header
with the first message. A [reload](reload.md) applies changes to new
connections.

Opening the connection has limits of its own: 30 seconds, and 10 more for TLS.
These also result in status 504.

## HTTP/2 uploads

Over HTTP/2, a client may send a certain amount of data before the origins have
taken it, and then has to wait. The top-level setting `HTTP2UploadWindow` is this
amount in bytes for all uploads of a connection together. One upload may use a
quarter of it, or 1 MiB if that is more.

```yaml
HTTP2UploadWindow: 67108864 # 64 MiB, and 16 MiB for each upload
```

The amount for one upload is also the most that it can send per round trip. With
the default of 4 MiB, that is 1 MiB, or about 80 Mbit/s for a client 100 ms away.
Raise the setting if such clients upload large files over faster connections.

An upload whose origin takes no data keeps its part. With the default, the other
uploads of the connection continue until four are stuck like this.

If origins take data more slowly than clients send it, the server can need this
much memory for each connection. With many connections, or little memory, a lower
value can be better. At the minimum of 1 MiB, a single stuck upload can hold up all
others on its connection.

A [reload](reload.md) applies changes to new connections. HTTP/1.1 and HTTP/3
connections do not use this setting.

## Client address headers

The proxy tells the origin of a TLS-terminating backend about the client in
these headers. It replaces whatever the client sent, so an origin can rely on
them if only SuhaibServer can connect to it.

| Header | Value | From a trusted proxy |
| --- | --- | --- |
| `X-Original-Remote-Ip` | Address of the connection to SuhaibServer | The same |
| `X-Real-IP` | Address of the connection | Kept |
| `X-Forwarded-For` | Address of the connection | Kept, and the address of the connection is appended |
| `X-Forwarded-Host` | Host that the client asked for | Kept |
| `X-Forwarded-Proto` | `https` | Kept |
| `Forwarded` | Removed | Kept |

PHP and other origins with CGI-style names cannot tell `X_Real_IP` or
`X.Real.IP` from `X-Real-IP`. Such spellings of these headers are always
removed.

An origin must not trust any other header about the client. The proxy passes on
`X-Forwarded-Port`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP` and
the like as the client sent them.

### Behind another proxy or a CDN

All connections then come from that proxy, and only it knows the client. List
its addresses at the top level to keep what it says in these headers.

```yaml
TrustedProxies:
  - 192.0.2.10
  - 10.20.0.0/16
  - "2001:db8:1::/48"
```

Entries are IP addresses or prefixes, not names. Quote IPv6 entries in YAML.
Headers from all other addresses are still replaced. If a trusted proxy leaves
out a header, the origin gets the value from the second column, so `X-Real-IP`
can be the address of the proxy. A [reload](reload.md) applies changes to new
connections.

- List only proxies that set or remove all of these headers. Many append to
  `X-Forwarded-For`, but pass on `X-Real-IP` or `Forwarded` as their own client
  sent it.
- If the proxy appends to `X-Forwarded-For`, clients choose the first addresses
  in it. Read it from the end. The last address is the connection to
  SuhaibServer, and the trusted proxy added the one before.
- Do not list a load balancer that passes TLS through. It cannot change
  headers, so every client behind it would be trusted. The same goes for
  gateways that replace the client's address with their own (source NAT), as
  Docker's userland proxy and Kubernetes services with
  `externalTrafficPolicy: Cluster` can do.
- `0.0.0.0/0` and `::/0` trust everyone. Use them only if nothing but your proxy
  can connect.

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

## Environment proxies

If `HTTPS_PROXY` is set, the server connects to HTTPS origins through that
proxy, except for loopback addresses and what `NO_PROXY` lists.

Plain HTTP origins are always contacted directly, whatever `HTTP_PROXY` says. A
proxy would take the destination from the client's `Host` header and not from
`OriginServer`. If an origin can only be reached through a proxy, use HTTPS for
it.

TCP pass-through also connects directly, and so do the checks of pool members
without a `HealthCheckPath`. For a pool of HTTPS origins that can only be
reached through a proxy, set `HealthCheckPath`. Those checks use the proxy.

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
sending a second request. `Connection: keep-alive`, which nginx and most
HTTP/1.1 servers send in responses and many clients in requests, is dropped in
place; any other `Connection` value takes the regular path.

On an eligible backend, the server also runs HTTP/2 connections itself
instead of handing them to Go's HTTP/2 server. Each connection allows 250
concurrent streams and limits [uploads](#http2-uploads) like the standard path.

The headers of one HTTP/2 request, including its URL, may take up to 64 KiB,
counted uncompressed and with 32 bytes added for each field, and have up to 500
fields. Larger ones get status 431, and those of more than about 1 MiB in
compressed form end the connection. The standard path and direct HTTP/1.1 allow
about 1 MiB. All unfinished requests of a connection together may hold 4 MiB of
headers and trailers, which is 16 KiB for each of 250 streams. Beyond that, new
streams are refused with `REFUSED_STREAM`, which tells the client that it can
safely send the request again. The trailers of one request have the same limits
as its headers, and trailers beyond a limit reset the stream.

Requests the direct path does not handle, such as uploads, run the regular
proxy handler on the same connection, with the same request and response
behavior as Go's HTTP/2 server. Bursts of streams the client resets
immediately are limited, and a connection that keeps opening streams beyond
the limit is closed with `ENHANCE_YOUR_CALM`. If the client does not read, a
stream that it resets can count until its queued response has been sent. A
client that sends control frames without reading the replies is disconnected
once 10,000 are waiting.

The standard proxy still handles uploads, upgrades and requests with
hop-by-hop headers other than `Connection: keep-alive` and `Keep-Alive`, or with
[client address headers](#client-address-headers) from a trusted proxy. An
HTTP/1.1 connection with such a request is served by Go's server from then on.
Later GET and HEAD requests on it still use the direct origin connections, but
take more CPU time than on other connections.

Request or completion hooks, metrics or an embedding application's own proxy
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

Each worker has its own heap, origin pool, health checks and metrics. It also has
its own keys for TLS session tickets. Clients that return to another worker need a
full handshake, which costs more CPU time, above all with RSA certificates.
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

Buffered copying takes 64 KiB of memory for each open tunnel, also while it is
idle. With thousands of long-lived connections, such as WebSockets or MQTT, enable
splice to save this memory, which needs more file descriptors instead.

`TCPSplice: true` requires `TerminateTLS: false`. On Linux, budget four extra
file descriptors per active tunnel for two pipes. Go may retain idle pipes
for reuse after connections close. On other operating systems, Go falls
back to ordinary copying.

If a single origin does not accept the connection within ten seconds, the proxy
closes the client connection. See [origin pools](origins.md#health-and-failure)
for several origins.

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

Earlier versions passed on `X-Real-IP`, `X-Forwarded-Host` and `Forwarded` from
every client and appended to its `X-Forwarded-For`, so that clients could forge
their address. The proxy now replaces these headers. If it runs behind another
proxy or a CDN and your origins use them, add
[`TrustedProxies`](#behind-another-proxy-or-a-cdn) when you upgrade. Otherwise,
origins see the address of that proxy for every client.

Files based on an earlier example set `SniSniffer.MaxReadSize` to 4096. Remove
the setting or raise it to 16384. Clients that resume an mTLS session with a
longer certificate chain are otherwise disconnected.

Earlier versions kept idle connections and stalled responses for any time. Check
the new [client timeouts](#client-timeouts) if a load balancer or another proxy
connects to SuhaibServer, or if clients pause downloads for minutes.

Earlier versions used the proxy from `HTTP_PROXY` for plain HTTP origins, SOCKS
proxies included. The server now [connects to them directly](#environment-proxies).

Requests that fail because an origin took too long, for example to accept the
connection, now get status 504 instead of 502.

Earlier versions sent clients the reason for a status 502 or 504 and the error of
a request hook that refused them. Both are now only in the [log](#logging).
Request hooks that ignore their `timeout` and return no error in the end now
refuse the request as well. [Completion hooks](../README.md#registering-hooks)
no longer delay the response and can run at the same time as those of other
requests.

Earlier versions guessed the `Content-Type` of responses without one. Clients
now get them [as the origin sent them](http-versions.md#origin-connections). If
they need a type, set it at the origin.

Earlier versions asked origins for gzip if the client had not, and unpacked the
response. Clients now get [the encoding that the origin
chooses](http-versions.md#origin-connections) for their own request. This saves
CPU time, but uncompressed responses take more bandwidth between the origin and
the proxy. Check origins that send gzip without being asked, because clients that
cannot unpack it no longer get help from the proxy.

Earlier versions let the client of an HTTP/2 connection send 1 MiB of uploads
before the origins had taken them. The default is now 4 MiB, which can take more
memory. Set [`HTTP2UploadWindow: 1048576`](#http2-uploads) to keep the old limit.

Log messages no longer contain addresses and hostnames, which are now in fields
such as `remoteAddr`, `sni` and `origin`. Check filters and alerts that match the
text. The server's own logger writes the first 100 entries with the same message
in a second, and then every 100th. This now also applies to `New connection`, so
the log is no basis for counting connections. Connections that end before a
ClientHello, such as port checks, are only logged at `debug`. Applications that
have set zap's global logger now [keep it](#embed-from-go).

The metric `suhaibserver_origin_errors_total` no longer counts requests that fail
because of the client, for example when it breaks off an upload.

The Docker image no longer runs as root. Before you upgrade, follow the
[steps](docker.md#upgrade-from-an-image-that-ran-as-root) that give it access to
your private keys and ACME storage.

## Embed from Go

Applications can construct a `server.Config` and call `server.Validate(cfg)`
or `server.Run(ctx, cfg)` directly. Validation and startup apply defaults to a
copy. The file-based equivalents are `server.ValidateFile(path)` and
`server.RunWithConfigFile(ctx, path)`. They accept a `server.Config` that you have
written with `json.Marshal` or `yaml.Marshal`.

The server logs to the global logger of [zap](https://pkg.go.dev/go.uber.org/zap).
If your application sets one with `zap.ReplaceGlobals` before it starts the
server, the server uses it as it is and ignores `LogLevel`. Otherwise, the server
sets one and removes it when it stops. Several servers in one process share it, at
the most detailed `LogLevel` among them.

The server clones Go's default HTTP transport for each pool, preserving
dial and HTTP/2 settings. It turns off automatic gzip compression, which is
[left to clients and origins](http-versions.md#origin-connections). If your
application replaces `http.DefaultTransport` with a different implementation of
`http.RoundTripper`, it retains control of pooling, proxies, compression and
timeouts. The two idle connection settings and `OriginResponseTimeout` then have
no effect. It must give up a request when the request's context ends. Otherwise, a
health check that hangs never ends, and that member of an
[origin pool](origins.md#health-and-failure) is not checked again.

A `Proxy` function that your application sets on the default transport is kept
and used for all origins. Do not return an HTTP proxy for plain HTTP origins, or
clients [choose the destination](#environment-proxies).

The [standalone Go example](../server/testdata/embed/main.go) registers an
audit hook, constructs a terminating backend and supports a validation-only
mode. Supply the named certificate files or adjust `CertsPath` before running
it. The integration test builds this example in a separate module that only
imports public packages.
