# Proxy benchmark

Compares SuhaibServer (the working tree and a baseline git ref) with nginx
and Traefik as TLS-terminating reverse proxies in front of the same HTTP/1.1 origin.

```sh
go run ./bench/runner                          # 3 paired rounds, all workloads
go run ./bench/runner -conformance             # also run h2spec against each proxy
go run ./bench/runner -workloads h2-1k,h1-1k -rounds 5 -base a439f37
```

`-base` takes any ref from `bbac0fb` on; older ones lack the server API that
`bench/benchserver` uses. `-base ""` leaves the baseline out.

Requires Docker with Compose and, by default, at least 11 CPUs in the Docker
VM (on macOS, Docker Desktop's Linux VM). On a smaller machine, set the
layout. Each container's CPU use is in the log and the JSON: the proxy should
be the only one that is full.

```sh
# 4 CPUs: one for the proxy, one for the origin, two for the client
go run ./bench/runner -base "" -proxy-cpus 0 -origin-cpus 1 -client-cpus 2,3 \
  -threads 2 -scale 0.25
```

If the hard limit on open files is below 65,536, set `BENCH_NOFILE` to it.
 Stop other busy containers first. The
stack is removed when the runner ends, fails or is interrupted. The runner prints a Markdown table and
writes it, with every per-run sample as JSON, to `bench/results/`.

## Setup

| Container | Role | CPUs |
|---|---|---|
| `origin` | nginx serving fixed 1 KiB and 64 KiB files over HTTP/1.1. Sends `Connection: keep-alive`, `ETag`, `Last-Modified` like a typical origin. | 2–4 |
| `suhaib` | The working tree, built with `bench/benchserver` (adds a debug listener on :6060 for allocation counters and pprof). `DirectHTTPMaxIdle: 512`. | 0–1 |
| `suhaib-default` | The same build without `DirectHTTPMaxIdle`, which is opt-in. | 0–1 |
| `suhaib-base` | The `-base` ref (default `main`), built the same way from a temporary worktree. | 0–1 |
| `nginx` | nginx 1.31 with a typical proxy config, one worker per proxy CPU. Client `keepalive_requests` is raised so h2load runs complete (see the config). | 0–1 |
| `nginx-tuned` | Adds pinned workers, unlimited keepalive both ways and a larger upstream pool. The config lists common tuning that made it slower. | 0–1 |
| `traefik` | Traefik 3.8 with default settings and a file provider. | 0–1 |
| `traefik-tuned` | Adds the experimental FastProxy and a larger origin pool. | 0–1 |
| `client` | h2load (nghttp2) and the response verifier. | 5–10 |

The CPUs are the defaults. All proxies share the same ones and only one is under load at a time. TLS 1.3
with `TLS_AES_128_GCM_SHA256` and an ECDSA P-256 certificate everywhere.
Every proxy adds `X-Forwarded-For`, `X-Forwarded-Proto` and the client's
address (`X-Original-Remote-Ip` from NGINX, `X-Real-Ip` from Traefik and both
from SuhaibServer) and keeps origin connections alive. SuhaibServer and Traefik
also add `X-Forwarded-Host`, and Traefik adds `-Port` and `-Server`.

## Method

1. Before measuring, `verify` fetches 2,000 responses per proxy over both
   HTTP/2 and HTTP/1.1 and compares each body's SHA-256 with the origin's.
2. For each round and workload, the proxies run in a freshly shuffled order
   (the seed is printed and recorded). Each run starts with a warm-up of a
   tenth of the requests on new connections, then the measured run.
3. A SuhaibServer run fails the whole benchmark unless every request
   succeeded with a 2xx and h2load counted exactly `requests × body size`
   body bytes. nginx and Traefik runs with failed requests are kept and flagged in the
   table with the failure count.

Proxy containers set `net.ipv4.tcp_tw_reuse=1`. Without it, stock nginx
(64 idle upstream connections) opens a new origin connection for most
requests at 512 concurrent streams and runs out of ephemeral ports.

Reported per run:

- **req/s**: h2load's throughput, with the lowest and highest round.
- **µs/req**: the proxy container's cgroup (v1 or v2) user and system CPU
  time over the measured run, divided by the request count. This includes
  TLS, the kernel network stack and the origin-side connections.
- **CPUs**: how many of its CPUs the proxy kept busy. Where an
  unlimited-rate run is marked "idle CPU", the proxy did not use all of it
  (one nginx worker can be full while the other waits), so compare CPU per
  request rather than req/s.
- **allocs (B)**: Go heap allocations and bytes per request from
  `runtime.MemStats` (SuhaibServer only).
- **p50/p95/p99**: from h2load's per-request log. In the unlimited-rate
  workloads the clients send as fast as they get answers, so latency there
  mostly reflects throughput. Use `h2-1k-5krps` or `h2-1k-20krps`, which offer
  every proxy the same load, to compare latency. The comparison only holds
  if every proxy keeps up with the rate.

The table shows the median of the rounds for each cell.

## Workloads

| Name | Protocol | Connections × streams | Path |
|---|---|---|---|
| `h2-1k` | HTTP/2 | 32 × 1 | `/1k.bin` |
| `h2-1k-varied` | HTTP/2 | 32 × 1 | 10,000 distinct `/v/item-N/...?id=N&page=M` URLs |
| `h2-64k` | HTTP/2 | 32 × 1 | `/64k.bin` |
| `h2-1k-m10` | HTTP/2 | 32 × 10 | `/1k.bin` |
| `h2-1k-m32` | HTTP/2 | 16 × 32 | `/1k.bin` |
| `h2-1k-noae` | HTTP/2 | 32 × 1 | `/1k.bin`, no `Accept-Encoding` |
| `h2-1k-20krps` | HTTP/2 | 32 × 10 | `/1k.bin`, 20,000 req/s offered |
| `h2-1k-5krps` | HTTP/2 | 32 × 10 | `/1k.bin`, 5,000 req/s offered |
| `h1-1k` | HTTP/1.1 | 32 | `/1k.bin` |
| `h1-1k-noae` | HTTP/1.1 | 32 | `/1k.bin`, no `Accept-Encoding` |
| `h1-64k` | HTTP/1.1 | 32 | `/64k.bin` |

Except in the `noae` workloads, every request sends
`accept-encoding: gzip, deflate, br`, like a browser.

The origin sends `Connection: keep-alive`, as nginx always does. Versions up
to `a439f37` forward such responses on the standard path even over HTTP/1.1,
so the `h1` rows for that baseline do not show its direct path.

## Conformance

`-conformance` runs h2spec 2.6.0 against each proxy and writes its output to
`bench/.work/`. The benchmark stops if h2spec does not finish or if the
working tree fails a case other than two known ones: like Go's server, it
answers requests with connection-specific fields or an unusual `TE` value
with a 400 instead of resetting the stream, which RFC 9113 §8.1.1 permits.

## Profiling

Run with `-keep` to leave the stack up, then for example:

```sh
docker compose -f bench/docker-compose.yaml exec client \
  curl -s 'http://suhaib:6060/debug/pprof/profile?seconds=10' > cpu.pb.gz &
docker compose -f bench/docker-compose.yaml exec client \
  h2load -c 32 -m 1 -n 400000 https://suhaib/1k.bin
go tool pprof -top cpu.pb.gz
```

`docker compose -f bench/docker-compose.yaml down` removes the stack.
