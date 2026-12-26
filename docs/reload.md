# Reload routes and certificates

On Unix, send `SIGHUP` to the running CLI after updating the configuration or certificate files.

1. Write all replacement files before sending the signal. Use atomic file replacement where possible.
2. Run `suhaibserver --validate /path/to/config.yaml` with the server's environment and permissions.
3. Run `kill -HUP "$PID"` or `docker kill --signal=HUP <container>` and check the server log for `Configuration reloaded`.

The server rereads the original configuration path and rebuilds routing, hook bindings, TLS certificate pairs, and client CA pools before switching traffic. A failed reload logs the error and leaves the previous configuration in service. Repeated signals may coalesce. Send another signal after correcting an error.

New TLS connections use the new routes, certificates, `TrustedProxies`, client timeouts and `OriginResponseTimeout`. Established tunnels and TLS sessions, including further requests on an HTTP keep-alive connection, continue with their original configuration until they close. After the last of them, [completion hooks](../README.md#registering-hooks) that still run have 30 seconds. A reload does not wait for any of this. HTTP redirect lookups use the latest routes. Restart the process to change `HttpPort`, `HttpsPort`, `HTTP3`, `ReusePort`, `MetricsAddr`, or `LogLevel`, or to apply a change immediately to all sessions. A reload that changes any restart-only setting rejects the entire update.

[ACME](acme.md) renewals run automatically. Restart to add or remove an ACME hostname or change its ACME settings. Reloads with unchanged ACME settings share the same certificate manager.

## Embedding

Use `server.RunWithReload(ctx, path, notifications)` with a caller-owned `<-chan os.Signal`. Each notification triggers a reload. Closing the channel stops reloads, and cancelling the context shuts down the server. The library does not register process signal handlers. `Run` and `RunWithConfigFile` retain their startup-only behavior.
