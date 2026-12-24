// Command benchserver runs SuhaibServer with a debug listener that reports
// allocation counters and pprof profiles. It listens on loopback unless
// BENCH_DEBUG_ADDR says otherwise, as the benchmark's containers do. It exists only for
// the benchmark harness; the production binary has no debug endpoint.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/Suhaibinator/SuhaibServer/server"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: benchserver <config-file>")
		os.Exit(2)
	}
	http.HandleFunc("/debug/allocs", func(w http.ResponseWriter, _ *http.Request) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		fmt.Fprintf(w, "%d %d %d\n", ms.Mallocs, ms.TotalAlloc, runtime.NumGoroutine())
	})
	addr := os.Getenv("BENCH_DEBUG_ADDR")
	if addr == "" {
		addr = "127.0.0.1:6060"
	}
	go func() { _ = http.ListenAndServe(addr, nil) }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	if err := server.RunWithReload(ctx, os.Args[1], reload); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
