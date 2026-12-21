package main

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateCommand(t *testing.T) {
	if path := os.Getenv("SUHAIBSERVER_TEST_VALIDATE_FILE"); path != "" {
		flag.CommandLine = flag.NewFlagSet("suhaibserver", flag.ExitOnError)
		os.Args = []string{"suhaibserver", "--validate", path}
		main()
		return
	}
	const valid = "Backends: [{Hostname: example.com, OriginServer: localhost, OriginPort: '443'}]\n"
	for _, tc := range []struct {
		data, message string
		wantExit      int
	}{
		{valid, "Configuration valid", 0},
		{valid + "HttpsPort: 65536", "HttpsPort", 1},
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestValidateCommand$")
		cmd.Env = append(os.Environ(), "SUHAIBSERVER_TEST_VALIDATE_FILE="+path)
		output, err := cmd.CombinedOutput()
		cancel()
		if cmd.ProcessState.ExitCode() != tc.wantExit || !strings.Contains(string(output), tc.message) {
			t.Errorf("validate: %v, output %s, want status %d and %q", err, output, tc.wantExit, tc.message)
		}
	}
}
