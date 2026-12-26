# Listener and shutdown behavior

The server binds the HTTP and HTTPS ports before accepting traffic. If either
port is unavailable, startup releases any port it opened and returns an error.
If only root may use ports below 1024 on your system, see
[ports in a container](docker.md#ports-80-and-443) or, with systemd, set
`AmbientCapabilities=CAP_NET_BIND_SERVICE`.
If a listener fails later, the server shuts down the other listener and returns
the serving error to the caller.

Running out of file descriptors does not stop the server. It logs the error,
keeps the connections it has and tries again at least once a second. New clients
wait until a descriptor is free. If this happens under normal load, raise the
limit, for example with `LimitNOFILE` in systemd or `ulimits` in Docker Compose.

Plain HTTP requests to any known hostname receive a permanent redirect to
HTTPS, including when the backend uses TCP pass-through. The redirect uses the
HTTPS listener's port (omitting 443) and preserves the escaped path and query.
Unknown hosts receive 404, and a request target that is neither a path nor an
HTTP URL receives 400. This listener gives a client 10 seconds to send a request
and 10 seconds to read the response, and closes idle connections after 30
seconds. For the HTTPS port, see [client timeouts](configuration.md#client-timeouts).

Send SIGINT or SIGTERM to the CLI, or cancel the context passed to
`server.Run` or `server.RunWithConfigFile` in an embedding application. Both
listeners stop accepting new connections. Active HTTP requests and TCP
tunnels have up to 30 seconds to finish before remaining connections close.
On Linux, this includes responses over HTTP/1.1 and HTTP/2 that a slow client
has yet to receive in full. A single client that has stopped reading is enough to
take up all of this time.
On the [direct path](configuration.md#direct-http-forwarding), an HTTP/2 client
that keeps sending frames can use up the 30 seconds without an active request.

Allow at least this much time before forcing a process exit during deployment.
Docker and Compose kill a container after 10 seconds by default. Use
`docker run --stop-timeout 35` or `stop_grace_period: 35s`, as in
[docker-compose.yaml](../docker-compose.yaml). To stop the CLI without waiting any
longer, send SIGINT or SIGTERM again. For the same reason, make sure that your setup
sends the signal only once. For example, if systemd runs a script that passes SIGTERM
on to the server, set `KillMode=mixed`.

Completion hooks have the rest of the 30 seconds before their context is
cancelled. This includes the hooks of WebSockets that end during this time.
Requests that are cut off at the end leave their hooks no time. Their context has
ended as well, and the process may exit before they do anything.
A request hook that ignores its context can delay the exit by one more second if
the request came over HTTP/3. A TLS handshake that waits for a certificate from
Let's Encrypt can take up the whole 30 seconds, but not more. If it arrived over
HTTP/3, other HTTP/3 clients only learn of the shutdown after it.

On other systems, HTTP/2 downloads can end sooner. The server closes a connection
one second after it has passed the last data to the operating system, even if the
client has not received all of it. A slow client can lose the end of a large
response this way, although shutdown reports no error. The
[direct path](configuration.md#direct-http-forwarding) waits longer, but only
while the client sends something at least once a second, such as flow-control
updates. To avoid cut downloads, take the server out of the load balancer and let
downloads finish before you stop it.

On cancellation the library returns `ctx.Err()` after shutdown. The CLI treats
signal-driven cancellation as a successful exit. Startup and serving errors
cause a nonzero exit.
