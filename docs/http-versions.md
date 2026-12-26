# HTTP versions

For a backend with `TerminateTLS: true`, the proxy chooses the backend from TLS SNI. The host of each request must belong to the same backend, as described [below](#request-host). The proxy applies mTLS policy and hooks to individual requests, including requests on a reused connection.

| Client protocol | How to connect | Connection behavior |
| --- | --- | --- |
| HTTP/1.0 | Send a versioned request over TLS. If the request omits `Host`, hooks and the origin receive the concrete SNI name, including on wildcard routes. | Closes by default. Request `Connection: keep-alive` for reuse when the response length is known. |
| HTTP/1.1 | Supply `Host` over TLS. The server supports ALPN `http/1.1`. | Persistent by default. Use `Connection: close` to end the connection. |
| HTTP/2 | Negotiate ALPN `h2` over TLS. | Multiple streams share one TCP connection. |
| HTTP/3 | See [HTTP/3 setup](http3.md). | Uses QUIC over UDP. |

A request must name a path such as `/a?b=1`, a full `http` or `https` URL, or `*` with `OPTIONS`. The proxy and the plaintext HTTP listener refuse anything else before mTLS policy, hooks and routing, including `CONNECT host:port` and a query with an unencoded space. The client gets status 400 or, for an invalid `:path` over HTTP/2 or HTTP/3, a stream error. Invalid methods and invalid names in `Trailer` also get status 400.

If the origin speaks HTTP/2, requests for upgrades other than WebSocket get status 400 as well, and requests with headers above the origin's limit get status 431. The proxy only knows this limit after a response on the same connection to the origin. Before that, the origin usually closes the connection, and the client gets status 502.

After an upgrade, for example to WebSocket, the proxy only copies bytes. It therefore ignores requests to upgrade to another form of HTTP, such as HTTP/2 without TLS (`h2c`) or HTTP over TLS (`TLS/1.2`). Otherwise the client could send the origin requests that mTLS policy and hooks do not see. The origin does not receive the `Upgrade` header, and the client continues with HTTP/1.1.

The plaintext HTTP listener redirects recognized hosts to HTTPS. It needs a host for this lookup because there is no TLS handshake. It does not serve cleartext HTTP/2 (`h2c`).

## Request host

The TLS name decides which client certificates and hooks apply, but the origin sees the host of the request, from `Host`, `:authority` or a full URL. If that host does not belong to the backend of the connection, the client gets status 421 (Misdirected Request). The mTLS policy, hooks and origin do not see such a request.

- The backends are compared, not the names. A connection to a wildcard backend can carry requests for all its hostnames, except those that have a backend of their own.
- Case, a port and one trailing dot make no difference.
- A host without a backend, such as an IP address, gets 421 as well.
- Browsers may reuse an HTTP/2 or HTTP/3 connection for another hostname that the certificate covers. After a 421, they repeat the request on a new connection.
- A load balancer or another proxy in front that opens its own TLS connections must send the requested host as the SNI name.
- With `TerminateTLS: false`, the proxy does not see the request. If the origin of such a backend also serves protected hosts, it has to make this check itself.

## Origin connections

The proxy negotiates the origin protocol independently. An `http` origin receives HTTP/1.1. With `https`, the default Go transport can negotiate HTTP/2 with an origin that advertises `h2`, or use HTTP/1.1. For example, a client can send HTTP/1.0 and receive an HTTP/1.0 response even when the proxy uses HTTP/2 upstream.

The proxy neither compresses nor unpacks responses. The origin gets the `Accept-Encoding` of the client, or none if the client sent none, and the client gets the response in the encoding that the origin chose.

If a response of the origin has no `Content-Type`, neither has the one that the client gets. The proxy does not guess a type, and with `X-Content-Type-Options: nosniff` browsers do not either. It removes `Content-Length` from informational (1xx) and 204 responses, where HTTP does not allow it.

With `TerminateTLS: false`, the proxy relays the TCP stream after SNI routing. The client and origin negotiate TLS and HTTP directly. The proxy cannot inspect these HTTP requests or apply per-path rules.

## Why HTTP/0.9 is excluded

HTTP/0.9 lacks a version token, request headers and a response status line. The terminating proxy requires a versioned request and uses status codes and headers for redirects, policy decisions and origin responses. [RFC 9112, Appendix C.1](https://www.rfc-editor.org/rfc/rfc9112.html#appendix-C.1) recommends disabling HTTP/0.9 on servers with name-based virtual hosts.

## Local verification

Run `go test -race ./server -run '^TestHTTPVersions$' -v` to exercise all four client protocols against both HTTP/1.1 and HTTP/2 origins. The tests use temporary certificates and loopback origins. They check request bodies, hook metadata, upstream negotiation, status forwarding, mTLS decisions and connection reuse.
