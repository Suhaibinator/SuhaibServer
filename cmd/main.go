package main

import (
	"context"
	"flag"
	"fmt"
	"os"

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

	if err := server.RunWithConfigFile(context.Background(), configFilePath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
