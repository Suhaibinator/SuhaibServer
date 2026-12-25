# Origin pools and HTTP path routes

Use an `Origins` list to distribute traffic across multiple servers. Existing
backends with `OriginServer`, `OriginPort` and optional `OriginScheme` continue to
work as single origins. Choose one of these two forms for the backend fallback.

```yaml
Backends:
  - Hostname: example.com
    TerminateTLS: true
    TlsCertFile: example.com.crt
    TlsKeyFile: example.com.key
    Origins:
      - OriginServer: web-a
        OriginPort: "8080"
      - OriginServer: web-b
        OriginPort: "8080"
    Routes:
      - PathPrefix: /api
        Origins:
          - OriginServer: api-a
            OriginPort: "8443"
            OriginScheme: https
            HealthCheckPath: /ready
          - OriginServer: api-b
            OriginPort: "8443"
            OriginScheme: https
            HealthCheckPath: /ready
      - PathPrefix: /api/v2
        Origins:
          - OriginServer: api-v2
            OriginPort: "8080"
  - Hostname: tunnel.example.com
    TerminateTLS: false
    Origins:
      - OriginServer: origin-a
        OriginPort: "443"
      - OriginServer: origin-b
        OriginPort: "443"
```

## Selection

Each HTTP request selects a pool after the backend's existing mTLS checks
and request hooks. The longest case-sensitive segment prefix of the decoded
URL path wins. For example, `/api/v2/items` selects `api-v2`, `/api/items` and
`/api` select the API pool, and `/apiary` uses the backend fallback. Prefixes
must be unique and start with a slash. Only the catch-all `/` can end in a slash.
The forwarded path and query retain their prefixes and values.
HTTP origins default to `http`. To use TLS upstream, set `OriginScheme: https`.

Each pool rotates the first candidate in configuration order and skips
unavailable members. A route with no healthy members returns HTTP 502. It
never sends that request to the fallback pool.

## Health and failure

Before sending traffic to a pool member, the proxy checks TCP connectivity.
Setting `HealthCheckPath` instead uses an independent GET to that origin and
requires a 2xx response. The check uses the origin host without incoming
request headers. The proxy does not follow redirects for checks. Checks run
on demand, time out after two seconds per member and cache results for five
seconds. Concurrent HTTP requests share a pending check.

If a connection to a member cannot be opened or its check fails, the member
stays unavailable for five seconds. The next selection after that checks it
again.

If a member accepts the connection but the request then fails without a
response, the proxy also sets the member aside for five seconds and prefers
the others. This does not prove that the origin is down. One broken URL can
cause it, or an idle connection that the origin closed just as it was reused.
So if no other member is available, the next request checks this one again at
once and uses it if the check passes. An upload that fails because of the
client, such as one with a malformed chunk, does not count against the origin.

The affected request can still receive a 502. Once dispatched, the proxy
never replays the request against another member. Ordinary origin HTTP
status codes pass through unchanged.

TCP pass-through selects a pool member per connection. The dial itself
checks availability with a two-second timeout per candidate. A failed dial
skips that candidate for five seconds and immediately tries the next.
If every dial fails, the proxy closes the client connection. Established
tunnels stay on one origin until close. TCP pass-through does not inspect
HTTP requests, so `Routes` and `HealthCheckPath` require TLS termination.
