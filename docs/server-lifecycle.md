# Listener and shutdown behavior

The server binds the HTTP and HTTPS ports before accepting traffic. If either
port is unavailable, startup releases any port it opened and returns an error.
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
Completion hooks have the rest of this time before their context is cancelled.
This includes the hooks of WebSockets that end during this time. Requests that
are cut off at the end leave their hooks no time. Their context has ended as
well, and the process may exit before they do anything.
Allow at least 30 seconds before forcing a process exit during deployment.

HTTP/2 downloads can end sooner. On the standard path, Go's HTTP/2 server closes
a connection one second after it has passed the last data to the operating
system, even if the client has not received all of it. A slow client can lose
the end of a large response this way, although shutdown reports no error. The
[direct path](configuration.md#direct-http-forwarding) waits for such clients
within the 30 seconds. It can tell exactly on Linux; elsewhere it waits as long
as the client keeps sending something, such as flow-control updates. To avoid
cut downloads, take the server out of the load balancer and let downloads finish
before you stop it.

On cancellation the library returns `ctx.Err()` after shutdown. The CLI treats
signal-driven cancellation as a successful exit. Startup and serving errors
cause a nonzero exit.
