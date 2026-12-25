# Wildcard hostnames

Use a quoted wildcard in `Backends[].Hostname` to send a group of subdomains
to one backend. This example passes TLS through to a shared origin, with a
dedicated origin for the API.

```yaml
Backends:
  - Hostname: "*.example.com"
    TerminateTLS: false
    OriginServer: shared.internal
    OriginPort: "443"

  - Hostname: api.example.com
    TerminateTLS: false
    OriginServer: api.internal
    OriginPort: "443"
```

Exact names take precedence regardless of configuration order. A wildcard
matches exactly one nonempty label. For the example above, `www.example.com`
uses the shared origin and `api.example.com` uses the dedicated one.
Add separate entries for `example.com` and deeper patterns such as
`*.eu.example.com` if needed.

TLS SNI, the [host of each request](http-versions.md#request-host) and HTTP
redirects use the same lookup rules. Matching ignores ASCII case and a single
trailing dot. HTTP lookup also ignores the port. Use ASCII
DNS names, including punycode for internationalized names. Duplicate names
after normalization, partial wildcards such as `app*.example.com` and multiple
wildcards such as `*.*.example.com` are rejected at startup.

Wildcard routing works with TLS termination and pass-through. The endpoint
terminating TLS must present a certificate covering the requested name.
A hook's `match.host` is a single hostname, not a pattern. Omit it to run the
hook for every hostname of a wildcard backend.
