# Benchmark results

SuhaibServer at commit `345914d` compared with NGINX 1.31.11 and Traefik 3.8.3,
measured on 24 December 2026 with the [benchmark in this repository](../bench/README.md),
which describes the setup, method and workloads.

Hardware: a cloud VM with 4 CPUs (Intel Xeon, 2.30 GHz). The proxy had one CPU,
the origin one and the load generator two. In every throughput run the proxy
used all of its CPU. All requests succeeded and every byte count was correct.

| Column | Configuration |
|---|---|
| SuhaibServer | `DirectHTTPMaxIdle: 512`, which is opt-in |
| SuhaibServer defaults | The same without `DirectHTTPMaxIdle` |
| NGINX | [Typical proxy configuration](../bench/conf/nginx-stock.conf) |
| NGINX tuned | [Larger origin pool, unlimited keepalive](../bench/conf/nginx-tuned.conf) |
| Traefik | [Default settings](../bench/conf/traefik.yaml) |
| Traefik tuned | [Experimental FastProxy, larger origin pool](../bench/conf/traefik-tuned.yaml) |

## Throughput

Requests per second: median of three rounds, with the lowest and highest.

| Workload | SuhaibServer | SuhaibServer defaults | NGINX | NGINX tuned | Traefik | Traefik tuned |
|---|---:|---:|---:|---:|---:|---:|
| `h2-1k` | 31,853 (30,455–34,611) | 9,685 (9,617–10,600) | 18,627 (18,369–21,316) | 20,041 (19,326–20,571) | 7,335 (7,219–8,217) | 8,470 (7,236–9,186) |
| `h2-1k-varied` | 29,976 (29,234–31,959) | 9,624 (8,800–10,020) | 19,859 (19,627–20,489) | 19,427 (19,388–20,701) | 7,410 (7,208–7,415) | 8,675 (8,475–9,038) |
| `h2-64k` | 15,062 (13,566–15,756) | 4,015 (3,869–4,176) | 5,937 (5,842–6,198) | 5,950 (5,870–6,214) | 4,164 (3,457–4,243) | 4,484 (4,275–4,636) |
| `h2-1k-m10` | 62,398 (56,938–63,133) | 10,486 (7,884–10,912) | 25,973 (24,772–28,828) | 26,418 (19,331–30,177) | 8,145 (7,949–8,749) | 8,714 (7,703–10,144) |
| `h2-1k-m32` | 56,062 (46,498–64,019) | 9,977 (8,566–10,208) | 16,395 (13,096–17,449) | 27,446 (22,955–27,666) | 7,456 (6,365–7,574) | 8,630 (8,262–10,034) |
| `h2-1k-noae` | 32,421 (24,850–33,669) | 10,278 (8,986–10,309) | 20,562 (19,831–21,621) | 19,845 (18,113–20,719) | 7,535 (6,837–7,858) | 8,681 (8,121–9,576) |
| `h1-1k` | 36,080 (31,870–37,044) | 13,692 (12,953–15,494) | 27,965 (26,330–28,641) | 27,171 (25,570–27,657) | 12,216 (11,236–12,724) | 13,441 (13,409–13,511) |
| `h1-1k-noae` | 34,350 (29,027–38,360) | 13,653 (12,812–15,240) | 25,823 (21,395–29,278) | 26,014 (25,933–29,123) | 11,303 (11,157–12,124) | 13,742 (12,610–14,487) |
| `h1-64k` | 12,507 (10,816–12,534) | 6,676 (6,561–7,988) | 9,446 (8,601–9,732) | 9,916 (8,978–10,671) | 6,333 (5,955–6,960) | 6,779 (6,718–7,566) |

## CPU time per request

Microseconds of user and system time, median of three rounds. Lower is better.

| Workload | SuhaibServer | SuhaibServer defaults | NGINX | NGINX tuned | Traefik | Traefik tuned |
|---|---:|---:|---:|---:|---:|---:|
| `h2-1k` | 31.9 | 103.5 | 54.1 | 50.5 | 136.9 | 118.8 |
| `h2-1k-varied` | 33.7 | 107.9 | 50.6 | 51.8 | 135.4 | 115.7 |
| `h2-64k` | 68.8 | 250.8 | 170.0 | 169.8 | 241.9 | 222.3 |
| `h2-1k-m10` | 16.4 | 95.7 | 38.9 | 38.3 | 123.0 | 115.1 |
| `h2-1k-m32` | 18.2 | 100.5 | 61.4 | 36.8 | 134.4 | 116.2 |
| `h2-1k-noae` | 31.2 | 97.8 | 49.4 | 51.0 | 133.0 | 115.5 |
| `h1-1k` | 28.2 | 73.7 | 36.1 | 37.2 | 82.5 | 74.7 |
| `h1-1k-noae` | 29.7 | 73.7 | 38.9 | 38.8 | 88.9 | 72.7 |
| `h1-64k` | 81.3 | 151.1 | 107.4 | 102.6 | 157.8 | 149.0 |

## Latency at 5,000 requests per second

Milliseconds, median of three rounds. Every proxy kept up with this rate.
NGINX is fastest here.

| Percentile | SuhaibServer | SuhaibServer defaults | NGINX | NGINX tuned | Traefik | Traefik tuned |
|---|---:|---:|---:|---:|---:|---:|
| p50 | 0.40 | 1.01 | 0.36 | 0.33 | 2.22 | 1.39 |
| p95 | 1.09 | 6.90 | 0.72 | 0.64 | 16.91 | 7.04 |
| p99 | 1.94 | 12.53 | 1.18 | 1.14 | 43.21 | 19.09 |

## Limits of this comparison

- All requests are GETs for small static bodies from one plain HTTP origin.
  Uploads, HTTPS origins, hooks and metrics use SuhaibServer's standard path,
  for which the "defaults" column is the better guide.
- One CPU per proxy says nothing about scaling over many CPUs.
- The load generator, origin and proxies share one virtual machine, and rounds
  varied noticeably. Treat small differences as noise.
- The images were built from the same sources as the benchmark's Dockerfiles,
  but the client ran h2load 1.59.0 on Ubuntu instead of Alpine because the
  Alpine package server was not reachable.

## Reproduce

```sh
go run ./bench/runner -base "" -proxy-cpus 0 -origin-cpus 1 -client-cpus 2,3 \
  -threads 2 -rounds 3 -scale 0.25 -seed 20261224 \
  -workloads h2-1k,h2-1k-varied,h2-64k,h2-1k-m10,h2-1k-m32,h2-1k-noae,h2-1k-5krps,h1-1k,h1-1k-noae,h1-64k
```
