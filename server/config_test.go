package server_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/Suhaibinator/SuhaibServer/server"
)

func TestValidationMatchesStartup(t *testing.T) {
	b := server.BackendConfig{
		Hostname: "example.com", TerminateTLS: true,
		OriginServer: "localhost", OriginPort: "80",
		TLSCertFile: "missing.crt", TLSKeyFile: "missing.key",
	}
	cfg := &server.Config{CertsPath: t.TempDir(), Backends: []server.BackendConfig{b}}
	check := func(c *server.Config, want string) {
		t.Helper()
		err := server.Validate(c)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate: expected %q in error, got %v", want, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if runErr := server.Run(ctx, c); runErr == nil || runErr.Error() != err.Error() {
			t.Fatalf("Run: got %v, expected %v", runErr, err)
		}
	}
	check(nil, "configuration")
	check(cfg, "missing.crt")
	cfg.Backends[0].Hooks.OnRequestReceived = []string{"unregistered"}
	cfg.Hooks = []server.HookConfig{{Name: "unregistered", Kind: hooks.OnRequestReceived}}
	check(cfg, "unregistered")
}

func TestPublicEmbeddingExampleBuildsOutsideModule(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mod := fmt.Sprintf(`module example.org/embed

go 1.26.5

require github.com/Suhaibinator/SuhaibServer v0.0.0
replace github.com/Suhaibinator/SuhaibServer => %q
`, root)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0600); err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile("../go.sum")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), sums, 0600); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("testdata/embed/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), src, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-mod=mod", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build external embedding program: %v\n%s", err, output)
	}
}
