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
It does check whether the current user can read and write the storage, so run it
as the user of the server.

## Storage in a container

The Docker image runs as UID and GID 65532, which must own the storage. Mount a
named volume at the path of the example above. If the volume is new, Docker takes
the owner from the image.

```sh
docker run -d --name suhaibserver --stop-timeout 35 -p 80:80 -p 443:443 \
  -v suhaibserver-acme:/var/lib/suhaibserver/acme \
  -v "$PWD/config:/etc/suhaibserver:ro" \
  ghcr.io/suhaibinator/suhaibserver:latest
```

A volume that an earlier version of the image has used belongs to root. So does a
new volume at another path. Stop the server and change the owner once.

```sh
docker run --rm -v suhaibserver-acme:/acme alpine chown -R 65532:65532 /acme
```

For a directory of the host, run `chown -R 65532:65532` on it. Leave the modes as
they are. The files contain private keys and are only for the server. See
[file permissions](docker.md#file-permissions) for other files.

## Renewal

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
