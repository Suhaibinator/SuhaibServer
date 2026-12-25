// Command runner drives the SuhaibServer vs nginx and Traefik benchmark.
//
//	go run ./bench/runner                 # build, verify, 3 paired rounds
//	go run ./bench/runner -conformance    # also run h2spec against each proxy
//	go run ./bench/runner -workloads h2-1k,h2-64k -rounds 5
//
// It builds the working tree ("suhaib") and a baseline git ref
// ("suhaib-base", default main), starts bench/docker-compose.yaml, checks
// every proxy returns the origin's bytes, then runs h2load against each
// proxy in a freshly shuffled order per workload and round. For each run it
// records throughput, the proxy container's cgroup CPU time, heap
// allocations (SuhaibServer only) and per-request latency, and it fails if
// any request errors or any byte count differs from the expected total.
//
// The stack is removed when the runner ends, fails or is interrupted, unless
// -keep is set.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type workload struct {
	Name   string
	H1     bool
	Path   string
	Varied bool
	Conns  int
	Max    int // concurrent streams per connection
	N      int
	Size   int64
	NoAE   bool // send no Accept-Encoding
	RPS    int  // offered load over all connections; 0 sends as fast as possible
}

var allWorkloads = []workload{
	{Name: "h2-1k", Path: "/1k.bin", Conns: 32, Max: 1, N: 200_000, Size: 1024},
	{Name: "h2-1k-varied", Path: "/v/", Varied: true, Conns: 32, Max: 1, N: 200_000, Size: 1024},
	{Name: "h2-64k", Path: "/64k.bin", Conns: 32, Max: 1, N: 60_000, Size: 65536},
	{Name: "h2-1k-m10", Path: "/1k.bin", Conns: 32, Max: 10, N: 300_000, Size: 1024},
	{Name: "h2-1k-m32", Path: "/1k.bin", Conns: 16, Max: 32, N: 300_000, Size: 1024},
	{Name: "h2-1k-noae", Path: "/1k.bin", Conns: 32, Max: 1, N: 200_000, Size: 1024, NoAE: true},
	{Name: "h2-1k-20krps", Path: "/1k.bin", Conns: 32, Max: 10, N: 200_000, Size: 1024, RPS: 20_000},
	{Name: "h2-1k-5krps", Path: "/1k.bin", Conns: 32, Max: 10, N: 50_000, Size: 1024, RPS: 5_000},
	{Name: "h1-1k", H1: true, Path: "/1k.bin", Conns: 32, Max: 1, N: 200_000, Size: 1024},
	{Name: "h1-1k-noae", H1: true, Path: "/1k.bin", Conns: 32, Max: 1, N: 200_000, Size: 1024, NoAE: true},
	{Name: "h1-64k", H1: true, Path: "/64k.bin", Conns: 32, Max: 1, N: 60_000, Size: 65536},
}

type sample struct {
	Workload  string  `json:"workload"`
	Target    string  `json:"target"`
	Round     int     `json:"round"`
	Requests  int     `json:"requests"`
	Seconds   float64 `json:"seconds"`
	RPS       float64 `json:"rps"`
	UserUS    float64 `json:"user_us_per_req"`
	SysUS     float64 `json:"sys_us_per_req"`
	CPUs      float64 `json:"cpus_used"`
	OriginCPU float64 `json:"origin_cpus_used"`
	ClientCPU float64 `json:"client_cpus_used"`
	Allocs    float64 `json:"allocs_per_req"`
	AllocB    float64 `json:"alloc_bytes_per_req"`
	HasAllocs bool    `json:"has_allocs"`
	Failed    int     `json:"failed"`
	P50ms     float64 `json:"p50_ms"`
	P95ms     float64 `json:"p95_ms"`
	P99ms     float64 `json:"p99_ms"`
}

var (
	rounds      = flag.Int("rounds", 3, "paired rounds per workload")
	baseRef     = flag.String("base", "main", "git ref built as the suhaib-base target (empty to skip)")
	targetsFlag = flag.String("targets", "suhaib,suhaib-default,suhaib-base,nginx,nginx-tuned,traefik,traefik-tuned", "proxies to measure")
	workFlag    = flag.String("workloads", "", "comma-separated workload names (default all)")
	scale       = flag.Float64("scale", 1, "multiplier for requests per run")
	skipBuild   = flag.Bool("skip-build", false, "reuse existing images")
	conformance = flag.Bool("conformance", false, "run h2spec against every proxy")
	keep        = flag.Bool("keep", false, "leave the stack running")
	threads     = flag.Int("threads", 6, "h2load threads (one per client CPU)")
	proxyCPUSet = flag.String("proxy-cpus", "0,1", "CPUs of the proxy under test")
	originCPUs  = flag.String("origin-cpus", "2-4", "CPUs of the origin")
	clientCPUs  = flag.String("client-cpus", "5-10", "CPUs of the load generator")
	seed        = flag.Uint64("seed", uint64(time.Now().UnixNano()), "shuffle seed")
)

var (
	root, benchDir string
	proxyCPUs      int             // number of CPUs in -proxy-cpus
	ctx            context.Context // canceled by an interrupt
	cleanups       []func()
)

// fatalError carries a fatal message to main, so that cleanups run.
type fatalError string

func main() {
	flag.Parse()
	var stop context.CancelFunc
	ctx, stop = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer func() {
		p := recover()
		for _, f := range slices.Backward(cleanups) {
			f()
		}
		if msg, ok := p.(fatalError); ok {
			if ctx.Err() != nil {
				msg = "interrupted"
			}
			fmt.Fprintln(os.Stderr, "runner: "+string(msg))
			os.Exit(1)
		} else if p != nil {
			panic(p)
		}
	}()
	benchmark()
}

func benchmark() {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	check(err, "find repository root")
	root = strings.TrimSpace(string(out))
	benchDir = filepath.Join(root, "bench")

	targets := strings.Split(*targetsFlag, ",")
	if *baseRef == "" {
		targets = slices.DeleteFunc(targets, func(t string) bool { return t == "suhaib-base" })
	}
	for k, v := range map[string]string{"PROXY": *proxyCPUSet, "ORIGIN": *originCPUs, "CLIENT": *clientCPUs} {
		check(os.Setenv("BENCH_"+k+"_CPUS", v), "set the CPU layout")
	}
	proxyCPUs = countCPUs(*proxyCPUSet)
	check(os.Setenv("BENCH_PROXY_COUNT", strconv.Itoa(proxyCPUs)), "set the CPU layout")
	workloads := allWorkloads
	if *workFlag != "" {
		workloads = nil
		for name := range strings.SplitSeq(*workFlag, ",") {
			i := slices.IndexFunc(allWorkloads, func(w workload) bool { return w.Name == name })
			if i < 0 {
				fatal("unknown workload %q", name)
			}
			workloads = append(workloads, allWorkloads[i])
		}
	}
	for i := range workloads {
		workloads[i].N = max(1000, int(float64(workloads[i].N)**scale))
	}

	writeCerts(targets)
	if !*skipBuild {
		build(slices.Contains(targets, "suhaib-base"))
	}
	if !*keep {
		cleanups = append(cleanups, func() {
			// Not tied to ctx, which an interrupt has canceled.
			if out, err := exec.Command("docker", composeArgs("down", "--remove-orphans")...).CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "runner: remove the stack: %v\n%s", err, out)
			}
		})
	}
	// Name the services: suhaib-base has no image when it is not measured.
	compose(append([]string{"up", "-d", "--wait", "--force-recreate", "origin", "client"}, targets...)...)
	waitReady(targets)

	logf("verifying responses byte for byte")
	var bases []string
	for _, t := range targets {
		bases = append(bases, "https://"+t)
	}
	run("docker", composeArgs("exec", "-T", "client", "verify", "-targets", strings.Join(bases, ","), "-n", "2000")...)

	if *conformance {
		for _, t := range targets {
			runConformance(t)
		}
	}

	for _, t := range targets {
		writeURIs(t)
	}

	rng := mrand.New(mrand.NewPCG(*seed, 0))
	logf("shuffle seed %d", *seed)
	var samples []sample
	for r := 1; r <= *rounds; r++ {
		for _, w := range workloads {
			order := slices.Clone(targets)
			rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
			for _, t := range order {
				s := measure(w, t, r)
				samples = append(samples, s)
				logf("round %d %-13s %-12s %9.0f req/s %7.2f µs/req (%.2fu/%.2fs) %.2f CPUs (origin %.2f, client %.2f) allocs %.2f p95 %.2f ms failed %d",
					r, w.Name, t, s.RPS, s.UserUS+s.SysUS, s.UserUS, s.SysUS, s.CPUs, s.OriginCPU, s.ClientCPU, s.Allocs, s.P95ms, s.Failed)
			}
		}
	}
	report(workloads, targets, samples)
}

func measure(w workload, target string, round int) sample {
	args := []string{"h2load", "-c", strconv.Itoa(w.Conns), "-m", strconv.Itoa(w.Max),
		"-t", strconv.Itoa(min(*threads, w.Conns)),
		"--tls13-ciphers=TLS_AES_128_GCM_SHA256"}
	if !w.NoAE {
		args = append(args, "-H", "accept-encoding: gzip, deflate, br")
	}
	if w.H1 {
		args = append(args, "--h1")
	}
	var uriArgs []string
	if w.Varied {
		uriArgs = []string{"-i", "/tmp/uris-" + target + ".txt"}
	} else {
		uriArgs = []string{"https://" + target + w.Path}
	}

	// Warm up connections, pools and caches.
	warm := append(slices.Clone(args), "-n", strconv.Itoa(max(w.N/10, w.Conns*w.Max)))
	run("docker", composeArgs(append(append([]string{"exec", "-T", "client"}, warm...), uriArgs...)...)...)

	// h2load appends to --log-file; start each measured run with an empty log.
	run("docker", composeArgs("exec", "-T", "client", "rm", "-f", "/tmp/lat.log")...)
	origin0, client0 := cpuStat("origin"), cpuStat("client")
	cpu0 := cpuStat(target)
	a0, hasAllocs := allocs(target)
	full := append(slices.Clone(args), "-n", strconv.Itoa(w.N), "--log-file=/tmp/lat.log")
	if w.RPS > 0 {
		full = append(full, "--rps", strconv.Itoa(w.RPS/w.Conns))
	}
	outText := run("docker", composeArgs(append(append([]string{"exec", "-T", "client"}, full...), uriArgs...)...)...)
	cpu1 := cpuStat(target)
	origin1, client1 := cpuStat("origin"), cpuStat("client")
	a1, _ := allocs(target)

	res := parseH2load(outText)
	failed := w.N - res.ok2xx
	if failed != 0 || res.succeeded != w.N || res.failed+res.errored+res.timeout != 0 {
		// Any SuhaibServer failure is a bug. Other proxies' failures are reported in
		// the table (for example, stock nginx exhausting origin ports).
		if strings.HasPrefix(target, "suhaib") || res.ok2xx == 0 {
			fatal("%s/%s: %d succeeded, %d 2xx, %d failed, %d errored, %d timeout of %d\n%s",
				w.Name, target, res.succeeded, res.ok2xx, res.failed, res.errored, res.timeout, w.N, outText)
		}
		failed = max(failed, 1)
	} else if want := int64(w.N) * w.Size; res.dataBytes != want {
		fatal("%s/%s: received %d body bytes, want %d", w.Name, target, res.dataBytes, want)
	}
	lat := latencies()
	n := float64(w.N)
	s := sample{
		Workload: w.Name, Target: target, Round: round, Requests: w.N,
		Seconds: res.seconds, RPS: res.rps,
		UserUS: float64(cpu1.user-cpu0.user) / n,
		SysUS:  float64(cpu1.sys-cpu0.sys) / n,
		P50ms:  pct(lat, 0.50), P95ms: pct(lat, 0.95), P99ms: pct(lat, 0.99),
		Failed: failed,
	}
	if res.seconds > 0 {
		s.CPUs = (s.UserUS + s.SysUS) * n / 1e6 / res.seconds
		s.OriginCPU = float64(origin1.user+origin1.sys-origin0.user-origin0.sys) / 1e6 / res.seconds
		s.ClientCPU = float64(client1.user+client1.sys-client0.user-client0.sys) / 1e6 / res.seconds
	}
	if hasAllocs {
		s.HasAllocs = true
		// Subtract the two debug requests themselves (a few hundred bytes).
		s.Allocs = float64(a1.mallocs-a0.mallocs) / n
		s.AllocB = float64(a1.bytes-a0.bytes) / n
	}
	return s
}

type h2loadResult struct {
	seconds, rps                               float64
	succeeded, failed, errored, timeout, ok2xx int
	dataBytes                                  int64
}

var (
	reFinished = regexp.MustCompile(`finished in ([0-9.]+)(m?s), ([0-9.]+) req/s`)
	reRequests = regexp.MustCompile(`requests: \d+ total, \d+ started, \d+ done, (\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout`)
	reStatus   = regexp.MustCompile(`status codes: (\d+) 2xx`)
	reTraffic  = regexp.MustCompile(`traffic: .*?, .*?\((\d+)\) data`)
)

func parseH2load(s string) h2loadResult {
	var r h2loadResult
	if m := reFinished.FindStringSubmatch(s); m != nil {
		r.seconds, _ = strconv.ParseFloat(m[1], 64)
		if m[2] == "ms" {
			r.seconds /= 1000
		}
		r.rps, _ = strconv.ParseFloat(m[3], 64)
	}
	if m := reRequests.FindStringSubmatch(s); m != nil {
		r.succeeded, _ = strconv.Atoi(m[1])
		r.failed, _ = strconv.Atoi(m[2])
		r.errored, _ = strconv.Atoi(m[3])
		r.timeout, _ = strconv.Atoi(m[4])
	}
	if m := reStatus.FindStringSubmatch(s); m != nil {
		r.ok2xx, _ = strconv.Atoi(m[1])
	}
	if m := reTraffic.FindStringSubmatch(s); m != nil {
		r.dataBytes, _ = strconv.ParseInt(m[1], 10, 64)
	}
	return r
}

// latencies reads h2load's per-request log: start, status, duration (µs).
func latencies() []float64 {
	out := run("docker", composeArgs("exec", "-T", "client", "cat", "/tmp/lat.log")...)
	var ms []float64
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		us, err := strconv.ParseFloat(f[2], 64)
		if err == nil {
			ms = append(ms, us/1000)
		}
	}
	slices.Sort(ms)
	return ms
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[min(len(sorted)-1, int(p*float64(len(sorted))))]
}

// countCPUs returns the size of a cpuset list such as "0,2-4".
func countCPUs(set string) int {
	n := 0
	for part := range strings.SplitSeq(set, ",") {
		from, to, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(from)
		check(err, "parse the CPU set")
		b := a
		if isRange {
			b, err = strconv.Atoi(to)
			check(err, "parse the CPU set")
		}
		n += b - a + 1
	}
	return n
}

type cpuTimes struct{ user, sys int64 }

// cpuStat reads a container's cgroup CPU counters (µs): cpu.stat on cgroup
// v2, and the cpuacct controller's nanosecond counters on v1.
func cpuStat(target string) cpuTimes {
	out := run("docker", composeArgs("exec", "-T", target, "sh", "-c",
		"cat /sys/fs/cgroup/cpu.stat 2>/dev/null || cat /sys/fs/cgroup/cpuacct/cpuacct.usage_user /sys/fs/cgroup/cpuacct/cpuacct.usage_sys")...)
	if f := strings.Fields(out); len(f) == 2 {
		user, err1 := strconv.ParseInt(f[0], 10, 64)
		sys, err2 := strconv.ParseInt(f[1], 10, 64)
		if err1 == nil && err2 == nil {
			return cpuTimes{user / 1000, sys / 1000}
		}
	}
	var c cpuTimes
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "user_usec":
			c.user = v
		case "system_usec":
			c.sys = v
		}
	}
	if c == (cpuTimes{}) {
		fatal("no CPU counters for %s in %q", target, out)
	}
	return c
}

type allocCounts struct{ mallocs, bytes int64 }

func allocs(target string) (allocCounts, bool) {
	if !strings.HasPrefix(target, "suhaib") {
		return allocCounts{}, false
	}
	out := run("docker", composeArgs("exec", "-T", "client", "curl", "-s", "http://"+target+":6060/debug/allocs")...)
	f := strings.Fields(out)
	if len(f) < 2 {
		fatal("bad allocs output %q", out)
	}
	m, _ := strconv.ParseInt(f[0], 10, 64)
	b, _ := strconv.ParseInt(f[1], 10, 64)
	return allocCounts{m, b}, true
}

// writeURIs creates the varied-path URI list: 10,000 distinct paths and
// queries, so neither proxy nor HPACK sees a repeating :path.
func writeURIs(target string) {
	var b strings.Builder
	for i := range 10000 {
		fmt.Fprintf(&b, "https://%s/v/item-%d/%x?id=%d&page=%d\n", target, i, i*2654435761, i, i%37)
	}
	cmd := exec.CommandContext(ctx, "docker", composeArgs("exec", "-T", "client", "sh", "-c", "cat > /tmp/uris-"+target+".txt")...)
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		fatal("write URIs: %v\n%s", err, out)
	}
}

var reH2spec = regexp.MustCompile(`(\d+) tests, (\d+) passed, (\d+) skipped, (\d+) failed`)

// knownH2spec lists the cases the working tree fails on purpose: like
// net/http, it answers such requests with a 400 instead of a stream error,
// which RFC 9113 section 8.1.1 permits.
var knownH2spec = []string{
	"Sends a HEADERS frame that contains the connection-specific header field",
	`Sends a HEADERS frame that contains the TE header field with any value other than "trailers"`,
}

// runConformance prints h2spec's failures. It stops the benchmark if h2spec
// did not finish, or if the working tree fails a case not in knownH2spec.
func runConformance(target string) {
	logf("h2spec against %s", target)
	host := target
	if strings.HasPrefix(target, "nginx") {
		// h2spec 2.6.0 panics when the host name is as short as "nginx".
		host = "suhaibbench-" + target + "-1"
	}
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "suhaibbench_default",
		"summerwind/h2spec:2.6.0", "-h", host, "-p", "443", "-t", "-k", "-o", "5")
	out, runErr := cmd.CombinedOutput() // h2spec exits 1 when a case fails
	path := filepath.Join(benchDir, ".work", "h2spec-"+target+".txt")
	check(os.WriteFile(path, out, 0o644), "write h2spec output")
	m := reH2spec.FindStringSubmatch(string(out))
	if m == nil || m[1] == "0" {
		fatal("h2spec did not finish against %s: %v\n%s", target, runErr, out)
	}
	logf("h2spec %s: %s", target, m[0])

	// Failures are listed as they happen and again in a summary.
	lines := strings.Split(string(out), "\n")
	var failed, unexpected []string
	for i, l := range lines {
		_, name, ok := strings.Cut(l, "× ")
		if !ok {
			continue
		}
		if _, after, ok := strings.Cut(name, ": "); ok {
			name = after
		}
		if name = strings.TrimSpace(name); slices.Contains(failed, name) {
			continue
		}
		failed = append(failed, name)
		fmt.Println("    × " + name)
		for j := i + 1; j < min(i+4, len(lines)); j++ {
			fmt.Println("        " + strings.TrimSpace(lines[j]))
		}
		if !slices.Contains(knownH2spec, name) {
			unexpected = append(unexpected, name)
		}
	}
	if target != "suhaib" {
		return
	}
	if n, _ := strconv.Atoi(m[4]); len(unexpected) > 0 || n > len(knownH2spec) {
		fatal("h2spec: %s fails %d cases, including unexpected ones: %q (see %s)", target, n, unexpected, path)
	}
}

func report(workloads []workload, targets []string, samples []sample) {
	stamp := time.Now().Format("20060102-150405")
	resDir := filepath.Join(benchDir, "results")
	check(os.MkdirAll(resDir, 0o755), "create results dir")
	js, _ := json.MarshalIndent(samples, "", "  ")
	check(os.WriteFile(filepath.Join(resDir, stamp+".json"), js, 0o644), "write json")

	var b strings.Builder
	fmt.Fprintf(&b, "Medians of %d paired rounds (seed %d). CPU is the proxy container's cgroup user/system time per request, and the CPUs it kept busy out of %d. The range after req/s covers all rounds. \"idle CPU\" marks unlimited-rate runs that left over a tenth of the CPU unused: something else limited them, so compare CPU per request, not req/s.\n\n", *rounds, *seed, proxyCPUs)
	fmt.Fprintf(&b, "| Workload |")
	for _, t := range targets {
		fmt.Fprintf(&b, " %s |", t)
	}
	fmt.Fprintf(&b, "\n|---|")
	for range targets {
		fmt.Fprintf(&b, "---:|")
	}
	fmt.Fprintln(&b)
	for _, w := range workloads {
		rate := ""
		if w.RPS > 0 {
			rate = fmt.Sprintf(", %s req/s offered", commas(float64(w.RPS)))
		}
		fmt.Fprintf(&b, "| **%s** (c=%d, m=%d%s) |", w.Name, w.Conns, w.Max, rate)
		for _, t := range targets {
			var ss []sample
			for _, s := range samples {
				if s.Workload == w.Name && s.Target == t {
					ss = append(ss, s)
				}
			}
			if len(ss) == 0 {
				fmt.Fprintf(&b, " — |")
				continue
			}
			med := func(f func(sample) float64) float64 {
				v := make([]float64, len(ss))
				for i, s := range ss {
					v[i] = f(s)
				}
				slices.Sort(v)
				return v[len(v)/2]
			}
			rps := func(s sample) float64 { return s.RPS }
			low, high := rps(ss[0]), rps(ss[0])
			for _, s := range ss {
				low, high = min(low, rps(s)), max(high, rps(s))
			}
			cpus := med(func(s sample) float64 { return s.CPUs })
			cell := fmt.Sprintf("%s req/s (%s–%s) · %.2f µs (%.2fu / %.2fs)",
				commas(med(rps)), commas(low), commas(high),
				med(func(s sample) float64 { return s.UserUS + s.SysUS }),
				med(func(s sample) float64 { return s.UserUS }),
				med(func(s sample) float64 { return s.SysUS }))
			cell += fmt.Sprintf(" · %.2f CPUs", cpus)
			if w.RPS == 0 && cpus < 0.9*float64(proxyCPUs) {
				cell += " (idle CPU)"
			}
			if ss[0].HasAllocs {
				cell += fmt.Sprintf(" · %.2f allocs (%.0f B)",
					med(func(s sample) float64 { return s.Allocs }),
					med(func(s sample) float64 { return s.AllocB }))
			}
			cell += fmt.Sprintf(" · p50/p95/p99 %.2f/%.2f/%.2f ms",
				med(func(s sample) float64 { return s.P50ms }),
				med(func(s sample) float64 { return s.P95ms }),
				med(func(s sample) float64 { return s.P99ms }))
			failedRuns, failedReqs := 0, 0
			for _, s := range ss {
				if s.Failed > 0 {
					failedRuns++
					failedReqs += s.Failed
				}
			}
			if failedRuns > 0 {
				cell += fmt.Sprintf(" · ⚠ %s failed requests in %d/%d runs", commas(float64(failedReqs)), failedRuns, len(ss))
			}
			fmt.Fprintf(&b, " %s |", cell)
		}
		fmt.Fprintln(&b)
	}
	check(os.WriteFile(filepath.Join(resDir, stamp+".md"), []byte(b.String()), 0o644), "write markdown")
	fmt.Println()
	fmt.Print(b.String())
	logf("results written to %s/%s.{md,json}", resDir, stamp)
}

func commas(v float64) string {
	s := strconv.FormatInt(int64(v+0.5), 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func writeCerts(targets []string) {
	dir := filepath.Join(benchDir, ".work", "certs")
	check(os.MkdirAll(dir, 0o755), "create cert dir")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err, "generate key")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "suhaibbench"},
		DNSNames:     append([]string{"suhaib", "suhaib-base", "nginx", "nginx-tuned"}, targets...),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	check(err, "create certificate")
	keyDER, err := x509.MarshalECPrivateKey(key)
	check(err, "marshal key")
	check(os.WriteFile(filepath.Join(dir, "bench.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644), "write cert")
	// World-readable so every container user can load it; benchmark only.
	check(os.WriteFile(filepath.Join(dir, "bench.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644), "write key")
}

func build(withBase bool) {
	logf("building suhaibbench-server:branch from the working tree")
	run("docker", "build", "-q", "-f", filepath.Join(benchDir, "Dockerfile.server"), "-t", "suhaibbench-server:branch", root)
	if withBase {
		wt := filepath.Join(benchDir, ".work", "base-src")
		_ = exec.Command("git", "-C", root, "worktree", "remove", "--force", wt).Run()
		_ = os.RemoveAll(wt)
		run("git", "-C", root, "worktree", "add", "--detach", wt, *baseRef)
		cleanups = append(cleanups, func() { _ = exec.Command("git", "-C", root, "worktree", "remove", "--force", wt).Run() })
		check(os.MkdirAll(filepath.Join(wt, "bench", "benchserver"), 0o755), "prepare base tree")
		src, err := os.ReadFile(filepath.Join(benchDir, "benchserver", "main.go"))
		check(err, "read benchserver")
		check(os.WriteFile(filepath.Join(wt, "bench", "benchserver", "main.go"), src, 0o644), "copy benchserver")
		logf("building suhaibbench-server:base from %s", *baseRef)
		run("docker", "build", "-q", "-f", filepath.Join(benchDir, "Dockerfile.server"), "-t", "suhaibbench-server:base", wt)
	}
	compose("build", "-q", "origin", "client")
}

func waitReady(targets []string) {
	for _, t := range targets {
		deadline := time.Now().Add(60 * time.Second)
		for {
			out, err := exec.CommandContext(ctx, "docker", composeArgs("exec", "-T", "client", "curl", "-sk", "--http2",
				"-o", "/dev/null", "-w", "%{http_code}", "https://"+t+"/1k.bin")...).Output()
			if err == nil && string(out) == "200" {
				break
			}
			if ctx.Err() != nil || time.Now().After(deadline) {
				fatal("%s not ready: %s %v", t, out, err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
}

func composeArgs(args ...string) []string {
	return append([]string{"compose", "-f", filepath.Join(benchDir, "docker-compose.yaml")}, args...)
}

func compose(args ...string) { run("docker", composeArgs(args...)...) }

func run(name string, args ...string) string {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		fatal("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func check(err error, what string) {
	if err != nil {
		fatal("%s: %v", what, err)
	}
}

func logf(format string, args ...any) {
	fmt.Printf("%s  "+format+"\n", append([]any{time.Now().Format("15:04:05")}, args...)...)
}

func fatal(format string, args ...any) {
	panic(fatalError(fmt.Sprintf(format, args...)))
}
