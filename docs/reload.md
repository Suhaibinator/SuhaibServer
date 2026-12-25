# Reload routes and certificates

On Unix, send `SIGHUP` to the running CLI after updating the configuration or certificate files.

1. Write all replacement files before sending the signal. Use atomic file replacement where possible.
2. Run `suhaibserver --validate /path/to/config.yaml` with the server's environment and permissions. In a container, use `docker exec <container> SuhaibServer --validate /etc/suhaibserver/config.yaml`.
3. Run `kill -HUP "$PID"` or `docker kill --signal=HUP <container>` and check the server log for `Configuration reloaded`.

The field `settingsChanged` of that message is `false` if the configuration has the same settings as before. This is normal after replacing only certificates. If you have edited the configuration, the server has read another file than you think. In a container, the usual reason is that `config.yaml` itself is mounted. The container then keeps the file that existed when it started, even if you replace it on the host. [Mount its directory](docker.md#configuration-directory) instead.

The server rereads the original configuration path and rebuilds routing, hook bindings, TLS certificate pairs, and client CA pools before switching traffic. A failed reload logs the error and leaves the previous configuration in service. Repeated signals may coalesce. Send another signal after correcting an error.

New TLS connections use the new routes, certificates, `TrustedProxies`, client timeouts, `HTTP2UploadWindow` and `OriginResponseTimeout`. Established tunnels and TLS sessions, including further requests on an HTTP keep-alive connection, continue with their original configuration until they close. After the last of them, [completion hooks](../README.md#registering-hooks) that still run have 30 seconds. A reload does not wait for any of this. HTTP redirect lookups use the latest routes. Restart the process to change `HttpPort`, `HttpsPort`, `HTTP3`, `ReusePort`, `MetricsAddr`, or `LogLevel`, or to apply a change immediately to all sessions. A reload that changes any restart-only setting rejects the entire update.

Clients can resume their TLS sessions after a reload if the certificate, the client CA and the mTLS settings of the hostname are the same as before. If any of them has changed, they need a full handshake. HTTP/3 never resumes sessions.

[ACME](acme.md) renewals run automatically. Restart to add or remove an ACME hostname or change its ACME settings. Reloads with unchanged ACME settings share the same certificate manager.

## Replace certificates

A new file does not inherit the owner and permissions of the one that it replaces. If the server does not run as root, give it access to a new private key before you move the key into place. The [Docker image](docker.md#file-permissions) runs as UID and GID 65532, so a renewal hook can do this:

```sh
install -m 640 -g 65532 "$NEW_KEY" /etc/nginx/ssl/.example.com.key
install -m 644 "$NEW_CERTIFICATE" /etc/nginx/ssl/.example.com.crt
mv /etc/nginx/ssl/.example.com.key /etc/nginx/ssl/example.com.key
mv /etc/nginx/ssl/.example.com.crt /etc/nginx/ssl/example.com.crt
docker kill --signal=HUP suhaibserver
```

If the server cannot read a file, the reload fails. The log names the file and the user, and the previous certificate stays in service.

## Embedding

Use `server.RunWithReload(ctx, path, notifications)` with a caller-owned `<-chan os.Signal`. Each notification triggers a reload. Closing the channel stops reloads, and cancelling the context shuts down the server. The library does not register process signal handlers. `Run` and `RunWithConfigFile` retain their startup-only behavior.
