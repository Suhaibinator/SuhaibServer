# HTTP/3 for TLS-terminating hosts

HTTP/3 is off by default. To enable it, add this top-level setting to a configuration with at least one TLS-terminating backend and restart SuhaibServer.

```yaml
HTTP3: true
```

Publish **both TCP and UDP** on the same HTTPS port. For example, with the default HTTPS port, Docker needs `-p 443:443/tcp -p 443:443/udp`. The listener uses the actual HTTPS port even when `HttpsPort` is `"0"`. Startup fails if that UDP socket is unavailable. Changing `HTTP3` requires a restart.

Clients can discover HTTP/3 through the `Alt-Svc` header on TCP HTTPS responses. With an HTTP/3-capable curl build, use `curl --http3-only -v https://example.com/` to test QUIC directly. Check for `h3` in the negotiated protocol and an HTTP/3 response.

The QUIC listener uses TLS 1.3 and selects certificates by SNI. Only TLS-terminating backends accept HTTP/3. TCP pass-through remains available over TCP. SuhaibServer does not forward QUIC packets to origins or change the configured origin protocol. ACME TLS-ALPN challenges still use TCP.

HTTP/3 streams share the normal [host check](http-versions.md#request-host), path routing, mTLS policies, hooks and proxied-request metrics. Each QUIC connection keeps the configuration selected at its handshake. Reloads apply to new connections. Session resumption and early data are disabled for QUIC. On shutdown, active streams can finish within the normal grace period.

When metrics are enabled, the HTTP active connection gauge includes established QUIC sessions. The TLS handshake error counter covers TCP only.
