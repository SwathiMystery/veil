// Package e2e boots the real server in process (docs/SPEC.md section 15,
// Integration). This file holds the smoke test of the wiring step: veil
// init, veil serve with every feature service attached, GET /v1/health,
// GET /v1/setup, an SMTP banner, and a clean shutdown. The mail round trips
// of section 15 live in native_test.go and cloudflare_test.go on the
// harness of harness_test.go.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/app"
	"github.com/SwathiMystery/veil/internal/cli"
	"github.com/SwathiMystery/veil/internal/config"
)

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func TestBootHealthSetupAndShutdown(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	pw := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pw, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// veil init with the Argon2 floor so the test stays fast.
	if code := cli.Run([]string{"init", "--data", data, "--password-file", pw,
		"--kdf-mem-kib", "19456", "--kdf-time", "2", "--recovery-kit", filepath.Join(dir, "kit.txt")}); code != 0 {
		t.Fatalf("veil init exit %d", code)
	}

	httpAddr := freePort(t)
	smtpAddr := freePort(t)
	cfg := config.Defaults()
	cfg.Listen = httpAddr
	cfg.DataDir = data
	cfg.ServiceKeyFile = filepath.Join(data, "service.key")
	cfg.SMTPListen = smtpAddr
	cfg.SMTPHostname = "mx.e2e.test"
	cfg.PublicURL = "http://" + httpAddr
	cfg.LogLevel = "warn"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	app.Install()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- cli.Serve(ctx, cfg, func(string) string { return "" }, &logs) }()

	client := &http.Client{Timeout: 3 * time.Second}
	var resp *http.Response
	var err error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case serr := <-done:
			t.Fatalf("serve exited early: %v\nlogs: %s", serr, logs.String())
		default:
		}
		resp, err = client.Get("http://" + httpAddr + "/v1/health")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("health never answered: %v\nlogs: %s", err, logs.String())
	}
	var health struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatalf("health body: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !health.OK {
		t.Fatalf("health %d ok=%v", resp.StatusCode, health.OK)
	}

	// GET /v1/setup is public and reports the initialized vault.
	resp, err = client.Get("http://" + httpAddr + "/v1/setup")
	if err != nil {
		t.Fatal(err)
	}
	var setup struct {
		Initialized bool `json:"initialized"`
		NeedsToken  bool `json:"needs_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&setup); err != nil {
		t.Fatalf("setup body: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/setup status %d", resp.StatusCode)
	}
	if !setup.Initialized {
		t.Error("setup should report initialized after veil init")
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type %q", ct)
	}

	// An identity read without a session is refused, not served.
	resp, err = client.Get("http://" + httpAddr + "/v1/identities")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /v1/identities without auth: %d, want 401", resp.StatusCode)
	}

	// The SMTP listener greets with 220 and the configured hostname.
	conn, err := net.DialTimeout("tcp", smtpAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial smtp: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	banner, err := bufio.NewReader(conn).ReadString('\n')
	fmt.Fprint(conn, "QUIT\r\n")
	conn.Close()
	if err != nil || !strings.HasPrefix(banner, "220 ") || !strings.Contains(banner, "mx.e2e.test") {
		t.Fatalf("smtp banner %q err %v", banner, err)
	}

	// Clean shutdown.
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v\nlogs: %s", err, logs.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("serve did not stop\nlogs: %s", logs.String())
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("errors were logged during boot:\n%s", logs.String())
	}
}
