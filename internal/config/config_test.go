package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	cfg, err := Load(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8787" || cfg.DataDir != "./data" || cfg.LogLevel != "info" {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.ServiceKeyFile != filepath.Join("./data", "service.key") {
		t.Fatalf("service key file = %q", cfg.ServiceKeyFile)
	}
	if !cfg.IsLoopback() || cfg.HasTLS() || cfg.SecureCookies() {
		t.Fatalf("loopback defaults: %+v", cfg)
	}
}

func TestPrecedence(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "veil.toml", `
# comment
listen = "0.0.0.0:1111"      # file
data = "/file/data"
log_level = "warn"
insecure = true
unlock_from = "10.0.0.0/8, 192.168.1.5"
`)
	env := envOf(map[string]string{
		"VEIL_CONFIG":    file,
		"VEIL_LISTEN":    "0.0.0.0:2222",
		"VEIL_LOG_LEVEL": "error",
	})
	cfg, err := Load([]string{"--listen", "0.0.0.0:3333"}, env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "0.0.0.0:3333" {
		t.Errorf("flag should win: %q", cfg.Listen)
	}
	if cfg.LogLevel != "error" {
		t.Errorf("env should beat file: %q", cfg.LogLevel)
	}
	if cfg.DataDir != "/file/data" {
		t.Errorf("file should beat default: %q", cfg.DataDir)
	}
	if !cfg.Insecure {
		t.Error("insecure from file")
	}
	if len(cfg.UnlockFrom) != 2 || cfg.UnlockFrom[1] != "192.168.1.5" {
		t.Errorf("unlock_from = %v", cfg.UnlockFrom)
	}
	if nets := cfg.UnlockNets(); len(nets) != 2 || nets[1].String() != "192.168.1.5/32" {
		t.Errorf("UnlockNets = %v", nets)
	}
	if cfg.ConfigPath != file {
		t.Errorf("ConfigPath = %q", cfg.ConfigPath)
	}
}

func TestConfigFlagAndMissingFile(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "x.toml", "listen = \"127.0.0.1:9\"\n")
	cfg, err := Load([]string{"--config", file}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:9" {
		t.Fatalf("listen = %q", cfg.Listen)
	}
	if _, err := Load([]string{"--config", filepath.Join(dir, "missing.toml")}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing explicit file err = %v", err)
	}
	// An absent default file is fine.
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(dir)
	if _, err := Load(nil, nil); err != nil {
		t.Fatalf("absent default file: %v", err)
	}
}

func TestTLSRule(t *testing.T) {
	cases := []struct {
		name string
		args []string
		ok   bool
	}{
		{"loopback no tls", []string{"--listen", "127.0.0.1:8787"}, true},
		{"localhost name", []string{"--listen", "localhost:8787"}, true},
		{"ipv6 loopback", []string{"--listen", "[::1]:8787"}, true},
		{"public no tls", []string{"--listen", "0.0.0.0:8787"}, false},
		{"empty host no tls", []string{"--listen", ":8787"}, false},
		{"public with cert", []string{"--listen", "0.0.0.0:8787", "--tls-cert", "c.pem", "--tls-key", "k.pem"}, true},
		{"public with acme", []string{"--listen", ":443", "--acme-host", "veil.example.com"}, true},
		{"public insecure", []string{"--listen", ":8787", "--insecure"}, true},
		{"cert without key", []string{"--listen", "127.0.0.1:8787", "--tls-cert", "c.pem"}, false},
		{"bad listen", []string{"--listen", "8787"}, false},
		{"bad log level", []string{"--log-level", "loud"}, false},
		{"bad public url", []string{"--public-url", "ftp://x"}, false},
		{"good public url", []string{"--public-url", "https://veil.example.com"}, true},
		{"bad cidr", []string{"--unlock-from", "10.0.0.0/99"}, false},
		{"smtp without hostname", []string{"--smtp-listen", ":2525"}, false},
		{"smtp with hostname", []string{"--smtp-listen", ":2525", "--smtp-hostname", "mx.example.com"}, true},
		{"unknown flag", []string{"--bogus"}, false},
	}
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(t.TempDir())
	for _, c := range cases {
		_, err := Load(c.args, nil)
		if c.ok && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", c.name, err)
		}
	}
}

func TestWarnings(t *testing.T) {
	c := Config{Listen: ":8787", Insecure: true}
	w := c.Warnings()
	if len(w) != 1 || !strings.Contains(w[0], "trust_proxy") {
		t.Fatalf("insecure without trust_proxy must warn: %v", w)
	}
	c.TrustProxy = true
	if w := c.Warnings(); len(w) != 0 {
		t.Fatalf("insecure with trust_proxy must not warn: %v", w)
	}
	if w := Defaults().Warnings(); len(w) != 0 {
		t.Fatalf("defaults must not warn: %v", w)
	}
}

func TestSecureCookies(t *testing.T) {
	c := Config{Listen: ":8787", Insecure: true}
	if c.SecureCookies() {
		t.Error("insecure without https public_url must not set Secure")
	}
	c.PublicURL, c.TrustProxy = "https://veil.example.com", true
	if !c.SecureCookies() {
		t.Error("insecure with https public_url and trust_proxy must set Secure")
	}
	c = Config{Listen: ":8787", TLSCert: "a", TLSKey: "b"}
	if !c.SecureCookies() {
		t.Error("tls sets Secure")
	}
}

func TestEnvBooleans(t *testing.T) {
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(t.TempDir())
	for _, v := range []string{"1", "true", "yes", "on", "TRUE"} {
		cfg, err := Load([]string{"--listen", ":1"}, envOf(map[string]string{"VEIL_INSECURE": v}))
		if err != nil || !cfg.Insecure {
			t.Errorf("VEIL_INSECURE=%s: %v %v", v, cfg.Insecure, err)
		}
	}
	if _, err := Load(nil, envOf(map[string]string{"VEIL_INSECURE": "maybe"})); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad bool err = %v", err)
	}
	cfg, err := Load(nil, envOf(map[string]string{"VEIL_SERVICE_KEY": "abc", "VEIL_SERVICE_KEY_FILE": "/run/secrets/sk", "VEIL_SETUP_TOKEN": "tok"}))
	if err != nil || cfg.ServiceKey != "abc" || cfg.ServiceKeyFile != "/run/secrets/sk" || cfg.SetupToken != "tok" {
		t.Errorf("env secrets: %+v %v", cfg, err)
	}
}

func TestServiceKeyRefusedInFile(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "veil.toml", "listen = \"127.0.0.1:9\"\nservice_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n")
	_, err := Load([]string{"--config", file}, nil)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("service_key in file err = %v", err)
	}
	if !strings.Contains(err.Error(), "service_key is not accepted in the config file") || !strings.Contains(err.Error(), "VEIL_SERVICE_KEY") {
		t.Fatalf("error should name the key and the alternative: %v", err)
	}
	// The same key from the environment is still accepted, and a file with
	// only service_key_file is fine.
	file2 := writeFile(t, dir, "ok.toml", "service_key_file = \"/run/secrets/sk\"\n")
	cfg, err := Load([]string{"--config", file2}, envOf(map[string]string{"VEIL_SERVICE_KEY": "abc"}))
	if err != nil || cfg.ServiceKey != "abc" || cfg.ServiceKeyFile != "/run/secrets/sk" {
		t.Fatalf("env key with file: %+v %v", cfg, err)
	}
}

func TestParseFlat(t *testing.T) {
	in := `
# leading comment

listen = "127.0.0.1:1" # trailing comment
port = 8787
flag = true
off=false
quoted = "a \"b\" \\ c\tend"
hash_in_string = "x#y"
`
	kv, err := ParseFlat(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"listen": "127.0.0.1:1", "port": "8787", "flag": "true", "off": "false",
		"quoted": "a \"b\" \\ c\tend", "hash_in_string": "x#y",
	}
	for k, v := range want {
		if kv[k] != v {
			t.Errorf("%s = %q want %q", k, kv[k], v)
		}
	}
	if len(kv) != len(want) {
		t.Errorf("extra keys: %v", kv)
	}
	bad := []string{
		"[table]\n",
		"novalue\n",
		"k = \n",
		"k = unquoted\n",
		"k = \"unterminated\n",
		"k = \"a\" trailing\n",
		"k = \"bad \\q escape\"\n",
		"k = 1\nk = 2\n",
		"bad key = 1\n",
		"k = 1.5\n",
	}
	for _, b := range bad {
		if _, err := ParseFlat(strings.NewReader(b)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: expected ErrInvalid, got %v", b, err)
		}
	}
	// CRLF files parse.
	kv, err = ParseFlat(strings.NewReader("a = 1\r\nb = \"x\"\r\n"))
	if err != nil || kv["a"] != "1" || kv["b"] != "x" {
		t.Errorf("crlf: %v %v", kv, err)
	}
	// Unknown keys in a file are an error at Load.
	dir := t.TempDir()
	f := writeFile(t, dir, "veil.toml", "bogus = 1\n")
	if _, err := Load([]string{"--config", f}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown key err = %v", err)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "127.5.5.5", "::1", "[::1]", "localhost", "LOCALHOST"} {
		if !IsLoopbackHost(h) {
			t.Errorf("%q should be loopback", h)
		}
	}
	for _, h := range []string{"", "0.0.0.0", "10.0.0.1", "example.com", "::"} {
		if IsLoopbackHost(h) {
			t.Errorf("%q should not be loopback", h)
		}
	}
}
