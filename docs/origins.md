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

`OriginServer` can contain underscores, as in the service names of Docker
Compose. Public hostnames in `Hostname` cannot. Checks with a `HealthCheckPath`
send this name as `Host`, and some frameworks, such as Django, answer 400 to one
with an underscore. The member then counts as down. Give such a service a network
alias without underscores and use that.

## Health and failure

Before sending traffic to a pool member, the proxy checks TCP connectivity.
Setting `HealthCheckPath` instead uses an independent GET to that origin and
requires a 2xx response. The check uses the origin host without incoming
request headers. The proxy does not follow redirects for checks. Checks time
out after two seconds, whatever `OriginResponseTimeout` is, and a result counts
for five seconds.

There is no fixed schedule. A request that comes across an expired result
starts a new check in the background, at most one per member. Meanwhile, the
proxy prefers members with a current result. If there are none, it goes on
using members that were healthy before. So a request only waits for a check if
no member is known to be healthy. This is the case after startup or a reload,
after about ten seconds without requests, and when all members are down. The
request then waits for four seconds at most. If no member has passed a check by
then, the client gets a 502.

If a connection to a member cannot be opened or its check fails, the member
stays unavailable for five seconds. It returns once a later check passes. The
[log](configuration.md#logging) says when a member has become unavailable and why,
and when it is back.

If a member accepts the connection but the request then fails without a
response, the proxy also sets the member aside for five seconds and prefers
the others. This does not prove that the origin is down. One broken URL can
cause it, or an idle connection that the origin closed just as it was reused.
So if no other member is available, the next request checks this one again at
once and uses it if the check passes. An upload that fails because of the
client, such as one with a malformed chunk, does not count against the origin.
Neither does one that a request hook ends, for example by limiting its size.

The affected request can still receive a 502, or a 504 if the member took too
long. Once dispatched, the proxy never replays the request against another
member. Ordinary origin HTTP status codes pass through unchanged.

By default, a member that accepts requests but never answers them stays in use,
and its clients wait. Two settings together prevent this:

- [`OriginResponseTimeout`](configuration.md#origin-response-timeout) limits the
  wait. The request gets a 504 and the member is set aside like after any other
  failure.
- `HealthCheckPath` keeps such a member out of use. Without it, the check only
  opens a connection, which still works, and the member returns after five
  seconds.

TCP pass-through selects a pool member per connection. The dial itself
checks availability with a two-second timeout per candidate. A failed dial
skips that candidate for five seconds and immediately tries the next. After
that, the proxy opens a connection in the background to see whether the
candidate is back, so that clients do not wait for it again. If all candidates
are down, a client waits for these checks for up to four seconds. If no origin
can be reached, the proxy closes the client connection. Established tunnels stay
on one origin until close. TCP pass-through does not inspect HTTP requests, so
`Routes` and `HealthCheckPath` require TLS termination.
