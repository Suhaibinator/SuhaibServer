package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Suhaibinator/SuhaibServer/server"
)

func main() {
	validate := flag.Bool("validate", false, "validate the configuration and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [--validate] <config-file>\n", os.Args[0])
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	configFilePath := flag.Arg(0)
	if *validate {
		if err := server.ValidateFile(configFilePath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("Configuration valid")
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// While connections drain, a second signal ends the process at once.
	context.AfterFunc(ctx, stop)
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	if err := server.RunWithReload(ctx, configFilePath, reload); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
