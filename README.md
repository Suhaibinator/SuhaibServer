# SuhaibServer

[![Build, Test, Publish](https://github.com/Suhaibinator/SuhaibServer/actions/workflows/ci.yaml/badge.svg)](https://github.com/Suhaibinator/SuhaibServer/actions/workflows/ci.yaml)

**SuhaibServer** is a reverse proxy designed to simplify and enhance TLS and mTLS (Mutual TLS) management beyond what is typically possible in solutions like NGINX or Apache. By leveraging **SNI (Server Name Indication)**, SuhaibServer allows you to define highly granular routing and security policies per domain—right down to specific URLs and query parameters.

---

## Key Features

### Advanced SNI Routing
- **Route incoming connections** based on SNI immediately.  
- **Simplify your configuration** by grouping all TLS/mTLS rules according to the hostname.

### HTTP versions
Terminating hosts accept HTTP/1.0, HTTP/1.1 and HTTP/2 over TCP. To add HTTP/3, set `HTTP3: true` and publish the same HTTPS port over UDP. See [client and origin protocols](docs/http-versions.md) and [HTTP/3 setup](docs/http3.md).

### Flexible TLS & mTLS Options
- **TCP Pass-Through**: Let the origin server handle TLS/mTLS completely.  
- **TLS Termination**: Terminate TLS at SuhaibServer, and pass requests on to the origin via HTTP or HTTPS.  
- **Granular mTLS**: Enforce mTLS on a per-path or per-query-parameter basis, or allow requests through without client certificates.

### Customizable Certificate Validation
- **Configure different root CAs** for each hostname or route.  
- **Control certificate validation** behavior for one service without affecting another.

### High-Granularity Policy Management
- **Easily combine criteria** such as routes, query parameters, SNI, and more.  
- **Use logical conditions** to decide whether to perform mTLS validation or simply forward traffic.

### Origin Server Flexibility
- **Explicitly define origin servers** for each route.  
- **Combine SuhaibServer’s advanced SNI logic** with your existing setups for maximum compatibility.

---

## Performance

With [direct HTTP forwarding](docs/configuration.md#direct-http-forwarding) enabled, SuhaibServer served 1.3–2.5× as many requests per second as NGINX and 1.8–7.2× as many as Traefik on the same single CPU.

| Requests per second | SuhaibServer | NGINX 1.31 | Traefik 3.8 | vs NGINX | vs Traefik |
|---|---:|---:|---:|---:|---:|
| HTTP/2, 1 KiB | **31,853** | 20,041 | 8,470 | 1.6× | 3.8× |
| HTTP/2, 1 KiB, 10 streams per connection | **62,398** | 26,418 | 8,714 | 2.4× | 7.2× |
| HTTP/2, 64 KiB | **15,062** | 5,950 | 4,484 | 2.5× | 3.4× |
| HTTP/1.1, 1 KiB | **36,080** | 27,965 | 13,441 | 1.3× | 2.7× |
| HTTP/1.1, 64 KiB | **12,507** | 9,916 | 6,779 | 1.3× | 1.8× |

Each proxy terminated TLS 1.3 in front of the same HTTP/1.1 origin. NGINX and Traefik were each measured with a typical and a tuned configuration, and the table shows whichever was faster. Values are medians of three rounds on a 4-CPU cloud VM, so expect different absolute numbers on your hardware.

- **The fast path is opt-in.** Set `DirectHTTPMaxIdle` on the backend. It covers GET and HEAD requests to a single plain HTTP origin. With the default settings, throughput is similar to Traefik's and 0.4–0.7× NGINX's.
- **NGINX has lower latency under light load.** At a fixed 5,000 requests per second, p95 was 0.64 ms for tuned NGINX, 1.09 ms for SuhaibServer and 7.04 ms for tuned Traefik.

See [all results and how to reproduce them](docs/benchmarks.md).

---

## Why SuhaibServer?
- **Fine-Grained mTLS Control**: Most reverse proxies only allow mTLS to be toggled on or off globally or at best at the server block level. SuhaibServer’s per-route customization puts you in full control.  
- **SNI-First Logic**: Routing is decided purely on the SNI before any additional overhead—perfect for multi-tenant or complex architectures.  
- **Clear, Modular Configuration**: Each domain or path can have a dedicated set of TLS rules, making your configuration easier to maintain and reason about.  
- **Seamless Integration**: Insert SuhaibServer into your stack without disrupting existing workflows, whether you need pass-through or termination for TLS.

---

See [automatic certificates with ACME](docs/acme.md) for opt-in issuance and renewal on exact hostnames.

For deployment tuning, see [direct HTTP forwarding](docs/configuration.md#direct-http-forwarding), [multiple Linux workers](docs/configuration.md#multiple-linux-workers) and [TCP pass-through](docs/configuration.md#tcp-pass-through).

## Getting Started

### Configure the proxy

Copy [config.example.yaml](config.example.yaml) to `config.yaml` and adapt the hostnames and origins to your environment. The example works with the bundled CLI and has two backends.

- `example.com` terminates TLS and forwards HTTP to `127.0.0.1:8080`. It requires a client certificate for paths beginning with `/admin` or requests with a `token` query parameter.
- `foo.bar` passes TLS through to `192.168.0.10:443`. The origin handles certificates for that hostname.

Provide the server certificate (`example.com.crt`), its private key (`example.com.key`) and the CA bundle for client certificates (`ca.crt`). Absolute paths are used as written. Relative filenames resolve against the top-level `CertsPath` directory, which defaults to `/etc/certs`.

### Build from source

Use **Go 1.26.12 or newer** as specified in [go.mod](go.mod), and with Go 1.27 use 1.27.5 or newer. Earlier releases have known vulnerabilities in the HTTP and TLS packages that this server uses. The [Dockerfile](Dockerfile) uses a newer Go toolchain for container builds.

```bash
git clone https://github.com/Suhaibinator/SuhaibServer.git
cd SuhaibServer
go build -o suhaibserver ./cmd/main.go
cp config.example.yaml config.yaml
# Edit config.yaml and install the certificate files before starting.
./suhaibserver ./config.yaml
```

By default the server listens on ports 80 and 443. If those ports are unavailable, set `HttpPort` and `HttpsPort` in the configuration.

### Run with Docker

Put your edited `config.yaml` into a directory of its own, `config` in these examples, and run them from the directory above it. Mount the directory and not the file, because a container does not notice when a mounted file is [replaced](docs/docker.md#configuration-directory). Set `CERTS_DIR` to the absolute path of your certificate directory on the host. Use a service name or IP reachable from the container for `OriginServer`. Inside a container, `127.0.0.1` refers to that container.

The image starts SuhaibServer with `/etc/suhaibserver/config.yaml` by default. Publish port 443 for TLS and port 80 for HTTP redirects. Omit `-p 80:80` if another service handles redirects. `--stop-timeout 35` leaves connections the 30 seconds that they have to finish when the server stops.

#### Access to private keys

The image does not run as root. Its user has the UID and GID 65532 and must be able to read your private keys. Give access to that group on the host, for each key that your configuration names, and do not make the keys readable by everyone.

```bash
CERTS_DIR=/etc/nginx/ssl
sudo chgrp 65532 "$CERTS_DIR/example.com.key"
sudo chmod 640 "$CERTS_DIR/example.com.key"
```

If another program needs the group that the keys have now, or if the directory itself is closed to other users, see [file permissions](docs/docker.md#file-permissions). A renewed key needs the same access [again](docs/reload.md#replace-certificates). Storage for [automatic certificates](docs/acme.md#storage-in-a-container) must belong to UID 65532.

**Earlier images ran as root.** If you have used one, [prepare the upgrade](docs/docker.md#upgrade-from-an-image-that-ran-as-root) before you start a newer one. Otherwise, the server may not start. Its error names the file that it cannot use.

#### Published image

The published build targets Linux/AMD64. On ARM hosts, build the image locally or use `--platform linux/amd64` with both `docker pull` and `docker run` if emulation is available.

```bash
CERTS_DIR=/etc/nginx/ssl
docker pull ghcr.io/suhaibinator/suhaibserver:latest
docker run -d --name suhaibserver --stop-timeout 35 \
  -p 80:80 -p 443:443 \
  -v "$CERTS_DIR:/etc/certs:ro" \
  -v "$PWD/config:/etc/suhaibserver:ro" \
  ghcr.io/suhaibinator/suhaibserver:latest
```

#### Local build

Run these commands from the repository root.

```bash
CERTS_DIR=/etc/nginx/ssl
docker build -t my-suhaibserver .
docker run -d --name suhaibserver --stop-timeout 35 \
  -p 80:80 -p 443:443 \
  -v "$CERTS_DIR:/etc/certs:ro" \
  -v "$PWD/config:/etc/suhaibserver:ro" \
  my-suhaibserver:latest
```

#### Docker Compose

[docker-compose.yaml](docker-compose.yaml) uses the published image and mounts the directory `config` next to it. Adjust the certificate volume if needed.

```bash
mkdir -p config
cp config.example.yaml config/config.yaml
# Edit config/config.yaml before starting.
docker compose up -d
```

## Configuration reference

Pass a YAML or JSON file to `suhaibserver <config-file>`. Use the field names and capitalization in [config.example.yaml](config.example.yaml).

- `SniSniffer` specifies `MaxReadSize` in bytes and a `Timeout` duration such as `5s`.
- `ClientIdleTimeout` and `ClientStallTimeout` end connections that clients keep open without using them. Check them if a load balancer or another proxy connects to SuhaibServer. See [client timeouts](docs/configuration.md#client-timeouts).
- `OriginResponseTimeout` limits how long an origin may take to start its response. It is off by default. See [origin response timeout](docs/configuration.md#origin-response-timeout).
- `HTTP2UploadWindow` limits how much uploaded data the proxy buffers for each HTTP/2 connection. Raise it if fast clients far away upload slowly. See [HTTP/2 uploads](docs/configuration.md#http2-uploads).
- `Backends` lists the hosts. Each entry has a `Hostname`, `TerminateTLS`, `OriginServer` and `OriginPort`.
- For TLS termination, set `TlsCertFile`, `TlsKeyFile` and the origin protocol (`OriginScheme` of `http` or `https`).
- `TrustedProxies` lists the addresses of a CDN or another proxy in front. Without it, origins see the address of that proxy as the client.

Origins of terminated connections find the client's address in `X-Real-IP` and `X-Forwarded-For`. By default, clients cannot forge these. See [client address headers](docs/configuration.md#client-address-headers) for the full list and which other headers not to trust.

### mTLS policies

For a terminating backend, set `MtlsEnabled: true` and supply `RootCAFile`. Omitting `MtlsPolicy` requires a client certificate on every request. To apply exceptions, add a policy to the backend.

```yaml
MtlsEnabled: true
RootCAFile: ca.crt
MtlsPolicy:
  Default: false
  Paths:
    - /admin
  Queries:
    - token
```

With `Default: false`, a matching path prefix or query key requires a certificate. With `Default: true`, matching requests are exempt. A request matching both lists still inverts the default only once. `Default` is `false` if you leave it out, so a list of public paths needs `Default: true`.

> **Do not combine `Default: true` with `Queries`** unless every page may be public. Clients choose the query themselves. With `Queries: [healthz]`, anyone can open `/admin?healthz` without a certificate.

`Paths` are compared with the decoded path, character by character. `/admin` also covers `/administrator`, while `/admin/` covers neither `/administrator` nor `/admin` itself. In the same way, an exemption for `/public` also exempts `/public-drafts`. Write entries decoded, such as `/my files` instead of `/my%20files`, and without wildcards: `/admin/` instead of `/admin/*`. `%2F` counts as `/`, so an exemption for `/public/` includes `/public%2Fx`, even if the origin reads that as a single segment. Entries that cannot match, and a policy without entries or `Default: true`, stop startup and fail `--validate`.

The origin receives the path and query as the client wrote them and may understand them differently. A request therefore needs a certificate, whatever `Default` says, in these cases:

- The backend has `Paths`, and the path contains `//`, a `.` or `..` segment, a backslash, `%00` or a doubly encoded character such as `%2561`. Encoded forms such as `%2e%2e` count too, and so do paths like `/x/;a/y` that contain `//` once `;` parameters are removed. This includes public URLs with another URL in the path, such as `/img/https://cdn.example.com/x.png`.
- The path matches an entry only if case or `;` parameters are ignored, such as `/Admin` or `/;v=1/admin`.
- The backend has `Queries`, the path matches no entry, and the query has an invalid `%` sequence, a `;`, a `#`, a doubly encoded key or more than 10,000 parameters.
- A query key is not an entry, but some origins read it as one, such as `TOKEN`, `token[]` or `%20token` for `token`, and `user.name` or `user[name` for `user_name`.

Other backends forward such requests unchanged. The proxy does not know the origin's own rules, such as a rewrite or an alias that serves a protected page under another path. Where you can, use `Default: true` and list the public paths, so that a path you did not think of needs a certificate.

A client cannot avoid the policy by connecting to one hostname and asking for another. Such a request gets [status 421](docs/http-versions.md#request-host), even if both hostnames share an origin. This does not cover [TCP pass-through](docs/configuration.md#tcp-pass-through), where the proxy does not see requests.

## Embedding SuhaibServer

### Registering Hooks

The bundled CLI and Docker image do not register custom hooks. Add hook definitions to your YAML only when your own binary registers the corresponding handlers.

SuhaibServer exposes an SDK in [`sdk/hooks`](sdk/hooks) so you can register request and completion hooks in your own code. Hooks are matched by host, path prefix, and HTTP method from YAML, and are executed in priority order.

```go
import (
    "context"
    "fmt"
    "log"

    "github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

func init() {
    hooks.Register(hooks.Registration{
        Name: "audit",
        Kind: hooks.OnRequestReceived,
        Handler: hooks.RequestHook(func(ctx context.Context, rc hooks.RequestCtx) error {
            log.Printf("trace=%s host=%s path=%s", rc.TraceID, rc.Host, rc.Path)
            return nil
        }),
    })

    hooks.Register(hooks.Registration{
        Name: "metrics",
        Kind: hooks.OnRequestCompleted,
        Handler: hooks.CompletionHook(func(ctx context.Context, rc hooks.ResponseCtx) error {
            fmt.Printf("status=%d latency=%s err=%v\n", rc.Status, rc.Latency, rc.Err)
            return nil
        }),
        Priority: 10,
    })
}
```

Add this top-level `Hooks` list to `config.yaml` and merge the backend’s `Hooks` block into the existing `example.com` entry.

```yaml
Hooks:
  - name: audit
    kind: on_request_received
    match:
      host: example.com
      path_prefix: /api
      methods: [GET, POST]
    timeout: 500ms
  - name: metrics
    kind: on_request_completed
    match:
      host: example.com

Backends:
  - Hostname: example.com
    # ...TLS/origin config...
    Hooks:
      on_request_received: [audit]
      on_request_completed: [metrics]
```

`host` is a single hostname. Case, a port and a trailing dot in the request make no difference. Omit it to run the hook for all hostnames of a wildcard backend.

`path_prefix` is compared like an entry in [`Paths`](#mtls-policies). The hook also runs for paths that the origin may read differently, such as `//api` or `/API`, so that clients cannot avoid it. Some of these have nothing to do with the prefix, such as `//other`. `RequestCtx.Host` and `RequestCtx.Path` contain what the client sent, with the path decoded. Normalize them before you compare them in a hook.

`RequestCtx.ClientIP` is the address of the connection, which can be a proxy in front. `X-Real-IP` and the other [client address headers](docs/configuration.md#client-address-headers) in `RequestCtx.Req` are already those for the origin, not what the client sent, and a request hook can change them. `X-Forwarded-For` still lacks the address of the connection, which the proxy adds last.

If a request hook returns an error, the client gets status 403 with the text `Forbidden`. The error itself only goes to the [log](docs/configuration.md#logging).

`timeout` sets when the hook's `ctx` ends. The proxy cannot stop a hook, so pass `ctx` to everything that takes time and return when it ends. A request hook that takes longer has failed, even if it returns no error in the end.

Completion hooks run in the background, so clients do not wait for them. Hooks of several requests can run at the same time. Their `ctx` does not end when the client leaves. At shutdown, the server waits for them like for active requests. If a request is still running at the [end of this time](docs/server-lifecycle.md), for example an open WebSocket, the `ctx` of its hooks has ended as well. To limit slow hooks, a backend runs those of at most 1000 requests in the background. Beyond that, clients wait again.

If the client presents a certificate, request hooks receive it in `RequestCtx.ClientCert` (including a SHA-256 fingerprint) so you can identify the caller.

### Minimal Go Entrypoint

If you prefer to embed SuhaibServer in your own binary, the public `server` package
exposes a blocking runner you can call from `main.go`:

```go
package main

import (
    "context"
    "log"

    "github.com/Suhaibinator/SuhaibServer/server"
)

func main() {
    // The call blocks until the context is canceled or an error occurs.
    if err := server.RunWithConfigFile(context.Background(), "./config.yaml"); err != nil {
        log.Fatalf("server failed: %v", err)
    }
}
```

See [configuration validation and embedding](docs/configuration.md) for the `--validate` command, default values, migration guidance and the public Go API.

To monitor proxy connections and request latency, enable the optional [Prometheus metrics endpoint](docs/metrics.md).

## Contributing

1. **Fork** this repository and create a branch for your feature or bugfix.  
2. **Test** your changes with `go test ./...`.  
3. **Submit** a Pull Request and fill out the template.

---

## License

SuhaibServer is licensed under the [MIT License](LICENSE).  