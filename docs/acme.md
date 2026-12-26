# Automatic certificates with ACME

Use this option for an exact DNS hostname where SuhaibServer terminates TLS.
The server uses [Go's autocert manager](https://pkg.go.dev/golang.org/x/crypto/acme/autocert)
with Let's Encrypt and the TLS-ALPN-01 challenge.

Point the hostname at this instance and make sure TCP port 443 reaches it with
the original TLS handshake intact. Mount persistent writable storage at the
configured absolute path. Review the [Let's Encrypt subscription agreement](https://letsencrypt.org/repository/)
before setting `AcceptTerms` to true.

```yaml
Backends:
  - Hostname: app.example.com
    TerminateTLS: true
    ACME:
      AcceptTerms: true
      CacheDir: /var/lib/suhaibserver/acme
      Email: ops@example.com
    OriginServer: 127.0.0.1
    OriginPort: "8080"
```

`Email` is optional. Omit `TlsCertFile` and `TlsKeyFile` on this backend.
Other hosts can still use file-based certificates or pass through TLS.
Use ASCII or Punycode names. Wildcards and IP addresses are unsupported.

The first TLS connection triggers issuance when the cache has no usable
certificate. That connection can take longer than usual or time out during
validation. The manager stores account keys, certificates and private keys in
a subdirectory for each hostname. Restrict access to the service account,
retain the storage across restarts and run one instance per managed hostname.
Configuration validation does not contact the CA or test public reachability.

The manager renews certificates in the background. New handshakes use a
successfully renewed certificate automatically. Existing connections continue
undisturbed. When renewal fails the manager retries and clients can continue
to use the previous certificate until expiry. Monitor expiry independently.
If there is no usable certificate and issuance fails, the reason is in the
[log](configuration.md#logging) entry `TLS handshake failed`. Its level is
`info`, so a higher `LogLevel` hides it.

Restart the process to add or remove an ACME hostname or change ACME settings.
Ordinary route reloads reuse the existing manager. For long-lived embedding
processes, autocert owns process-lifetime renewal timers. Server shutdown
prevents new outbound ACME requests, but cannot remove those timers.
