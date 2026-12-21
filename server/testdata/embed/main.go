// Example program using the public configuration API from an external module.
package main

import (
	"context"
	"log"
	"os"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/Suhaibinator/SuhaibServer/server"
)

func main() {
	if err := hooks.Register(hooks.Registration{
		Name: "audit", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(ctx context.Context, r hooks.RequestCtx) error {
			log.Print(r.Host)
			return nil
		}),
	}); err != nil {
		log.Fatal(err)
	}
	cfg := &server.Config{
		HttpPort: "8080", HttpsPort: "8443",
		Hooks: []server.HookConfig{{Name: "audit", Kind: hooks.OnRequestReceived}},
		Backends: []server.BackendConfig{{
			Hostname: "example.com", TerminateTLS: true,
			TLSCertFile: "example.com.crt", TLSKeyFile: "example.com.key",
			OriginServer: "127.0.0.1", OriginPort: "9000",
			Hooks: server.BackendHooks{OnRequestReceived: []string{"audit"}},
		}},
	}
	if len(os.Args) == 2 && os.Args[1] == "--validate" {
		if err := server.Validate(cfg); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := server.Run(context.Background(), cfg); err != nil {
		log.Fatal(err)
	}
}
