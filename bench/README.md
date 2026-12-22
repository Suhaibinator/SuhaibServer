# Proxy benchmark

Compares SuhaibServer (the working tree and a baseline git ref) with nginx
as TLS-terminating reverse proxies in front of the same HTTP/1.1 origin.

```sh
go run ./bench/runner                          # 3 paired rounds, all workloads
go run ./bench/runner -conformance             # also run h2spec against each proxy
go run ./bench/runner -workloads h2-1k,h1-1k -rounds 5 -base v1.4.0
```

Requires Docker with Compose and at least 11 CPUs in the Docker VM (on
macOS, Docker Desktop's Linux VM). The runner prints a Markdown table and
writes it, with every per-run sample as JSON, to `bench/results/`.

## Setup

| Container | Role | CPUs |
|---|---|---|
| `origin` | nginx serving fixed 1 KiB and 64 KiB files over HTTP/1.1. Sends `Connection: keep-alive`, `ETag`, `Last-Modified` like a typical origin. | 2–4 |
| `suhaib` | The working tree, built with `bench/benchserver` (adds a debug listener on :6060 for allocation counters and pprof). `DirectHTTPMaxIdle: 512`. | 0–1 |
| `suhaib-base` | The `-base` ref (default `main`), built the same way from a temporary worktree. | 0–1 |
| `nginx` | nginx 1.29 with a typical proxy config, two workers. Client `keepalive_requests` is raised so h2load runs complete (see the config). | 0–1 |
| `nginx-tuned` | Adds pinned workers, unlimited keepalive both ways, a larger upstream pool and bigger proxy buffers. | 0–1 |
| `client` | h2load (nghttp2) and the response verifier. | 5–10 |

All proxies share CPUs 0–1 and only one is under load at a time. TLS 1.3
with `TLS_AES_128_GCM_SHA256` and an ECDSA P-256 certificate everywhere.
Every proxy adds `X-Forwarded-For`, `X-Forwarded-Proto` and
`X-Original-Remote-Ip` and keeps origin connections alive.

## Method

1. Before measuring, `verify` fetches 2,000 responses per proxy over both
   HTTP/2 and HTTP/1.1 and compares each body's SHA-256 with the origin's.
2. For each round and workload, the proxies run in a freshly shuffled order
   (the seed is printed and recorded). Each run starts with a warm-up of a
   tenth of the requests on new connections, then the measured run.
3. A SuhaibServer run fails the whole benchmark unless every request
   succeeded with a 2xx and h2load counted exactly `requests × body size`
   body bytes. nginx runs with failed requests are kept and flagged in the
   table with the failure count.

Proxy containers set `net.ipv4.tcp_tw_reuse=1`. Without it, stock nginx
(64 idle upstream connections) opens a new origin connection for most
requests at 400 concurrent streams and runs out of ephemeral ports.

Reported per run:

- **req/s**: h2load's throughput.
- **µs/req**: the proxy container's cgroup v2 `cpu.stat` user and system
  time over the measured run, divided by the request count. This includes
  TLS, the kernel network stack and the origin-side connections.
- **allocs (B)**: Go heap allocations and bytes per request from
  `runtime.MemStats` (SuhaibServer only).
- **p95**: from h2load's per-request log.

The table shows the median of the rounds for each cell.

## Workloads

| Name | Protocol | Connections × streams | Path |
|---|---|---|---|
| `h2-1k` | HTTP/2 | 32 × 1 | `/1k.bin` |
| `h2-1k-varied` | HTTP/2 | 32 × 1 | 10,000 distinct `/v/item-N/...?id=N&page=M` URLs |
| `h2-64k` | HTTP/2 | 32 × 1 | `/64k.bin` |
| `h2-1k-m10` | HTTP/2 | 32 × 10 | `/1k.bin` |
| `h2-1k-m100` | HTTP/2 | 4 × 100 | `/1k.bin` |
| `h1-1k` | HTTP/1.1 | 32 | `/1k.bin` |
| `h1-64k` | HTTP/1.1 | 32 | `/64k.bin` |

Every request sends `accept-encoding: gzip, deflate, br`, like a browser.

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
