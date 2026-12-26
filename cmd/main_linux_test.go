package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const argsVariable = "SUHAIBSERVER_TEST_ARGS"

func TestMain(m *testing.M) {
	if args := os.Getenv(argsVariable); args != "" {
		flag.CommandLine = flag.NewFlagSet("suhaibserver", flag.ExitOnError)
		os.Args = append([]string{"suhaibserver"}, strings.Split(args, "\n")...)
		main()
		return
	}
	os.Exit(m.Run())
}

// command runs main in a process of an unprivileged user. If the tests run as
// root, that is the user of the Docker image.
func command(t *testing.T, args ...string) (cmd *exec.Cmd, uid int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	// The user may not have access to the directory of os.Args[0].
	cmd = exec.CommandContext(ctx, "/proc/self/exe")
	cmd.Env = append(os.Environ(), argsVariable+"="+strings.Join(args, "\n"))
	uid = os.Geteuid()
	if uid == 0 {
		uid = 65532
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532}}
	}
	return cmd, uid
}

// writeFixtures creates a configuration that the server can run with.
func writeFixtures(t *testing.T, settings string) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "config.yaml")
	for name, data := range map[string][]byte{
		"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		"ca.crt":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		"config.yaml": fmt.Appendf(nil, `CertsPath: %q
HttpPort: "0"
HttpsPort: "0"
Backends:
  - {Hostname: tls.test, TerminateTLS: true, TlsCertFile: tls.crt, TlsKeyFile: tls.key, MtlsEnabled: true, RootCAFile: ca.crt, OriginServer: 127.0.0.1, OriginPort: "9"}
%s`, dir, strings.ReplaceAll(settings, "DIR", dir)),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, path
}

const acmeBackend = `  - {Hostname: acme.test, TerminateTLS: true, ACME: {AcceptTerms: true, CacheDir: DIR/acme}, OriginServer: 127.0.0.1, OriginPort: "9"}
`

// Whoever upgrades to an image with another user has to learn from the error
// which file that user cannot use.
func TestPermissionErrors(t *testing.T) {
	type perm struct {
		name string // of a directory, with a slash at the end, or a file
		mode os.FileMode
	}
	for _, tc := range []struct {
		name, settings string
		perms          []perm
		want           string
	}{
		{"key", "", []perm{{"tls.key", 0}}, "open DIR/tls.key: permission denied"},
		{"certificate", "", []perm{{"tls.crt", 0}}, "open DIR/tls.crt: permission denied"},
		{"client CA", "", []perm{{"ca.crt", 0}}, "open DIR/ca.crt: permission denied"},
		{"configuration", "", []perm{{"config.yaml", 0}}, "open DIR/config.yaml: permission denied"},
		{"no ACME directory", acmeBackend, []perm{{"./", 0o555}}, "cannot write to DIR/acme: permission denied"},
		{"ACME directory", acmeBackend, []perm{{"acme/", 0o555}}, "cannot write to DIR/acme: permission denied"},
		{"ACME directory of a host", acmeBackend, []perm{{"acme/", 0o777}, {"acme/acme.test/", 0o555}},
			"cannot write to DIR/acme/acme.test: permission denied"},
		{"ACME account", acmeBackend, []perm{{"acme/", 0o777}, {"acme/acme.test/", 0o777}, {"acme/acme.test/acme_account+key", 0}},
			"open DIR/acme/acme.test/acme_account+key: permission denied"},
		{"old ACME account", acmeBackend, []perm{{"acme/", 0o777}, {"acme/acme.test/", 0o777}, {"acme/acme.test/acme_account.key", 0}},
			"open DIR/acme/acme.test/acme_account.key: permission denied"},
		{"ACME certificate", acmeBackend, []perm{{"acme/", 0o777}, {"acme/acme.test/", 0o777}, {"acme/acme.test/acme.test", 0}},
			"open DIR/acme/acme.test/acme.test: permission denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, path := writeFixtures(t, tc.settings)
			for _, p := range tc.perms {
				file := filepath.Join(dir, p.name)
				if strings.HasSuffix(p.name, "/") {
					_ = os.Mkdir(file, 0o755)
				} else if f, err := os.OpenFile(file, os.O_CREATE, 0o600); err != nil {
					t.Fatal(err)
				} else {
					_ = f.Close()
				}
				if err := os.Chmod(file, p.mode); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(file, 0o755) // or it cannot be removed
			}
			for _, args := range [][]string{{"--validate", path}, {path}} {
				cmd, uid := command(t, args...)
				output, _ := cmd.CombinedOutput()
				if cmd.ProcessState.ExitCode() != 1 {
					t.Errorf("%q: %v, want status 1", args, cmd.ProcessState)
				}
				for _, want := range []string{strings.ReplaceAll(tc.want, "DIR", dir), fmt.Sprintf("runs as UID %d", uid), "docs/docker.md"} {
					if !strings.Contains(string(output), want) {
						t.Errorf("%q: got %q, want %q", args, output, want)
					}
				}
			}
		})
	}
}

// The checks for ACME must not leave anything behind that the server's own user
// could not use later.
func TestValidateLeavesNoFiles(t *testing.T) {
	dir, path := writeFixtures(t, acmeBackend)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadDir(dir)
	cmd, _ := command(t, "--validate", path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	if after, _ := os.ReadDir(dir); len(after) != len(before) {
		t.Errorf("got %v, want %v", after, before)
	}
}

func TestLowPortNotAllowed(t *testing.T) {
	const port = 81
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start")
	if err != nil {
		t.Skip(err)
	}
	if first, _ := strconv.Atoi(strings.TrimSpace(string(data))); first <= port {
		t.Skipf("any user can use port %d", port)
	}
	for _, setting := range []string{"HttpPort", "HttpsPort"} {
		_, path := writeFixtures(t, "")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		data = []byte(strings.Replace(string(data), setting+`: "0"`, fmt.Sprintf("%s: %d", setting, port), 1))
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd, uid := command(t, path)
		output, _ := cmd.CombinedOutput()
		for _, want := range []string{"on port 81:", fmt.Sprintf("runs as UID %d", uid), "ip_unprivileged_port_start", "docs/docker.md"} {
			if !strings.Contains(string(output), want) {
				t.Errorf("%s: got %q, want %q", setting, output, want)
			}
		}
	}
}

// process is a running server with the lines of its log.
type process struct {
	*exec.Cmd
	lines *bufio.Scanner
}

func start(t *testing.T, path string) (p process, uid int) {
	t.Helper()
	cmd, uid := command(t, path)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return process{cmd, bufio.NewScanner(stderr)}, uid
}

// waitFor returns the first line that contains text. The process is killed if
// it does not appear in time, which ends its log.
func (p process) waitFor(t *testing.T, text string) string {
	t.Helper()
	for p.lines.Scan() {
		if strings.Contains(p.lines.Text(), text) {
			return p.lines.Text()
		}
	}
	t.Fatalf("no line with %q", text)
	return ""
}

func (p process) signal(t *testing.T, s os.Signal) {
	t.Helper()
	if err := p.Process.Signal(s); err != nil {
		t.Fatal(err)
	}
}

func TestReloadPermissionError(t *testing.T) {
	dir, path := writeFixtures(t, "")
	p, uid := start(t, path)
	p.waitFor(t, "Listening for")
	key := filepath.Join(dir, "tls.key")
	if err := os.Chmod(key, 0); err != nil {
		t.Fatal(err)
	}
	p.signal(t, syscall.SIGHUP)
	line := p.waitFor(t, "keeping previous routes")
	for _, want := range []string{"open " + key + ": permission denied", fmt.Sprintf("runs as UID %d", uid), "docs/docker.md"} {
		if !strings.Contains(line, want) {
			t.Errorf("got %q, want %q", line, want)
		}
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	p.signal(t, syscall.SIGHUP)
	// The file is the same as at the start.
	if line := p.waitFor(t, "Configuration reloaded"); !strings.Contains(line, `"settingsChanged":false`) {
		t.Errorf("got %q", line)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`  - {Hostname: new.test, OriginServer: 127.0.0.1, OriginPort: "9"}`); err != nil {
		t.Fatal(err)
	}
	file.Close()
	p.signal(t, syscall.SIGHUP)
	if line := p.waitFor(t, "Configuration reloaded"); !strings.Contains(line, `"settingsChanged":true`) {
		t.Errorf("got %q", line)
	}
	p.signal(t, syscall.SIGTERM)
	for p.lines.Scan() {
	}
	if err := p.Wait(); err != nil {
		t.Error(err)
	}
}

// The first signal lets connections finish, here a tunnel that stays open. The
// next one ends the process.
func TestSecondSignalStopsAtOnce(t *testing.T) {
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	_, path := writeFixtures(t, fmt.Sprintf("  - {Hostname: tunnel.test, OriginServer: 127.0.0.1, OriginPort: %d}\n", origin.Addr().(*net.TCPAddr).Port))
	p, _ := start(t, path)
	match := regexp.MustCompile(`HTTPS on \S*:(\d+)`).FindStringSubmatch(p.waitFor(t, "Listening for"))
	address := net.JoinHostPort("127.0.0.1", match[1])
	client, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go tls.Client(client, &tls.Config{ServerName: "tunnel.test"}).Handshake()
	tunnel, err := origin.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()

	p.signal(t, syscall.SIGTERM)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		for p.lines.Scan() {
		}
		_ = p.Wait()
	}()
	for { // Draining begins when the server stops listening.
		conn, err := net.Dial("tcp", address)
		if err != nil {
			break
		}
		conn.Close()
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-exited:
		t.Fatalf("%v, want the server to wait for the tunnel", p.ProcessState)
	default:
	}
	deadline := time.After(10 * time.Second)
	for {
		_ = p.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
			if status := p.ProcessState.Sys().(syscall.WaitStatus); !status.Signaled() || status.Signal() != syscall.SIGTERM {
				t.Errorf("got %v, want it to end with the signal", p.ProcessState)
			}
			return
		case <-deadline:
			t.Fatal("the server ignores further signals while draining")
		case <-time.After(20 * time.Millisecond):
		}
	}
}
