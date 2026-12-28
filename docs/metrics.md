# Prometheus metrics

Set the top-level `MetricsAddr` in YAML or JSON to enable a dedicated HTTP listener.

```yaml
MetricsAddr: "127.0.0.1:9091"
```

The default is an empty address, which disables the listener. The endpoint serves plaintext without authentication. Use loopback or an appropriate private network. A bind failure stops startup. Changing the address requires a restart.

Example Prometheus configuration

```yaml
scrape_configs:
  - job_name: suhaibserver
    static_configs:
      - targets: ["127.0.0.1:9091"]
```

Use `curl http://127.0.0.1:9091/metrics` to inspect the same data. Each running server has its own counters. Reloading routes keeps the current counters.

| Metric | Meaning |
| --- | --- |
| `suhaibserver_active_connections{mode}` | Routed connections, including local TLS handshakes and pending TCP dials. The modes are `http` for TLS termination and `tcp` for pass-through. |
| `suhaibserver_handshake_errors_total{stage}` | ClientHello read or parsing errors (`sniff`) and locally terminated connections closed before completing the TLS handshake (`tls`). |
| `suhaibserver_origin_errors_total{mode}` | HTTP requests that got no valid response from the origin and failed TCP origin connections. Requests that fail because of the client, for example during an upload, do not count. An exception are [headers above the limit](http-versions.md) of an origin with HTTP/2 if the proxy does not know the limit yet. The rare request that fails only because another one was cancelled at the same moment does not count either. Origin HTTP status codes are counted separately. |
| `suhaibserver_http_requests_total{status_class}` | Completed proxied requests grouped by `1xx` through `5xx` or `other`. |
| `suhaibserver_http_request_duration_seconds` | Histogram measured at the same point as the completion hook, including response streaming. |

The HTTP counters and histogram exclude redirects, requests that the proxy itself refuses, for example with status 401, 403 or 421 or because of an invalid method, and metrics scrapes. In TCP pass-through the origin handles TLS and HTTP, so those handshake results and HTTP responses are unavailable. Labels have a fixed set of values. Hostnames, paths, queries, client identities and error strings are omitted.
