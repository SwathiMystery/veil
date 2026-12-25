// Package config loads the "veil serve" configuration with the precedence
// flags > environment (VEIL_*) > flat veil.toml > defaults, and validates it,
// including the TLS rule of docs/SPEC.md section 4.8.
//
// The file grammar is deliberately flat: one "key = value" per line, values
// are a double quoted string, an integer or true/false, "#" starts a comment,
// no tables, no arrays. Lists (unlock_from) are comma separated strings.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is the resolved serve configuration. Field comments give the flag,
// the environment variable and the file key.
type Config struct {
	// ConfigPath is --config / VEIL_CONFIG; default ./veil.toml when present.
	ConfigPath string
	// Listen is --listen / VEIL_LISTEN / listen; default 127.0.0.1:8787.
	Listen string
	// PublicURL is --public-url / VEIL_PUBLIC_URL / public_url.
	PublicURL string
	// DataDir is --data / VEIL_DATA / data; default ./data.
	DataDir string
	// TLSCert and TLSKey are --tls-cert, --tls-key / VEIL_TLS_CERT, VEIL_TLS_KEY / tls_cert, tls_key.
	TLSCert string
	TLSKey  string
	// ACMEHost is --acme-host / VEIL_ACME_HOST / acme_host (x/crypto/acme/autocert).
	ACMEHost string
	// Insecure is --insecure / VEIL_INSECURE / insecure: allow a non loopback listen without TLS.
	Insecure bool
	// TrustProxy is --trust-proxy / VEIL_TRUST_PROXY / trust_proxy: honor X-Forwarded-Proto and X-Forwarded-For.
	TrustProxy bool
	// SMTPListen is --smtp-listen / VEIL_SMTP_LISTEN / smtp_listen (port 25 listener, for example :2525).
	SMTPListen string
	// SMTPHostname is --smtp-hostname / VEIL_SMTP_HOSTNAME / smtp_hostname (EHLO name and MX target).
	SMTPHostname string
	// SubmissionListen is --submission-listen / VEIL_SUBMISSION_LISTEN / submission_listen (R2, parsed but unused in R1).
	SubmissionListen string
	// LogLevel is --log-level / VEIL_LOG_LEVEL / log_level: debug, info, warn, error.
	LogLevel string
	// UnlockFrom is --unlock-from / VEIL_UNLOCK_FROM / unlock_from: CIDRs allowed to call login, unlock, recover and setup.
	UnlockFrom []string
	// ServiceKey is VEIL_SERVICE_KEY (base64 of 32 bytes); takes precedence
	// over the file. It is accepted from the environment only (docs/SPEC.md
	// section 4.1), never from veil.toml.
	ServiceKey string
	// ServiceKeyFile is VEIL_SERVICE_KEY_FILE; default <data>/service.key.
	ServiceKeyFile string
	// SetupToken is VEIL_SETUP_TOKEN; when empty veil serve generates one.
	SetupToken string
}

// Defaults returns the built in configuration.
func Defaults() Config {
	return Config{
		Listen:   "127.0.0.1:8787",
		DataDir:  "./data",
		LogLevel: "info",
	}
}

// DefaultConfigFile is read when it exists and no --config was given.
const DefaultConfigFile = "veil.toml"

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("config: invalid")

// fileKeys maps file and environment keys to setters. The environment name is
// "VEIL_" + upper(key).
var fileKeys = []string{
	"listen", "public_url", "data", "tls_cert", "tls_key", "acme_host", "insecure", "trust_proxy",
	"smtp_listen", "smtp_hostname", "submission_listen", "log_level", "unlock_from",
	"service_key", "service_key_file", "setup_token",
}

// envOnlyKeys are secrets read from VEIL_* variables only. A config file that
// carries one is refused so the S class key never sits in plaintext next to
// listen and public_url (section 4.1 allows data/service.key or the
// environment, nothing else).
var envOnlyKeys = map[string]string{
	"service_key": "set VEIL_SERVICE_KEY or point service_key_file at a 0600 file instead",
}

// set applies one key with a string value, parsing bools where needed.
func (c *Config) set(key, val string) error {
	switch key {
	case "listen":
		c.Listen = val
	case "public_url":
		c.PublicURL = val
	case "data":
		c.DataDir = val
	case "tls_cert":
		c.TLSCert = val
	case "tls_key":
		c.TLSKey = val
	case "acme_host":
		c.ACMEHost = val
	case "insecure", "trust_proxy":
		b, err := parseBool(val)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrInvalid, key, err)
		}
		if key == "insecure" {
			c.Insecure = b
		} else {
			c.TrustProxy = b
		}
	case "smtp_listen":
		c.SMTPListen = val
	case "smtp_hostname":
		c.SMTPHostname = val
	case "submission_listen":
		c.SubmissionListen = val
	case "log_level":
		c.LogLevel = val
	case "unlock_from":
		c.UnlockFrom = splitList(val)
	case "service_key":
		c.ServiceKey = val
	case "service_key_file":
		c.ServiceKeyFile = val
	case "setup_token":
		c.SetupToken = val
	default:
		return fmt.Errorf("%w: unknown key %q", ErrInvalid, key)
	}
	return nil
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off", "":
		return false, nil
	}
	return false, fmt.Errorf("not a boolean: %q", s)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// FlagSet returns the "veil serve" flag set bound to c. Only flags the user
// actually passes are applied by Load, so defaults in the flag set are
// placeholders that never override the file or environment.
func FlagSet(name string, c *Config) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&c.ConfigPath, "config", c.ConfigPath, "path to the flat veil.toml")
	fs.StringVar(&c.Listen, "listen", c.Listen, "HTTP listen address")
	fs.StringVar(&c.PublicURL, "public-url", c.PublicURL, "external URL of this instance")
	fs.StringVar(&c.DataDir, "data", c.DataDir, "data directory")
	fs.StringVar(&c.TLSCert, "tls-cert", c.TLSCert, "TLS certificate file")
	fs.StringVar(&c.TLSKey, "tls-key", c.TLSKey, "TLS key file")
	fs.StringVar(&c.ACMEHost, "acme-host", c.ACMEHost, "host name for automatic Let's Encrypt certificates")
	fs.BoolVar(&c.Insecure, "insecure", c.Insecure, "allow a non loopback listen without TLS (behind a reverse proxy)")
	fs.BoolVar(&c.TrustProxy, "trust-proxy", c.TrustProxy, "honor X-Forwarded-Proto and X-Forwarded-For")
	fs.StringVar(&c.SMTPListen, "smtp-listen", c.SMTPListen, "inbound SMTP listen address, for example :2525")
	fs.StringVar(&c.SMTPHostname, "smtp-hostname", c.SMTPHostname, "EHLO host name and MX target")
	fs.StringVar(&c.SubmissionListen, "submission-listen", c.SubmissionListen, "SMTP submission listen address (not in this release)")
	fs.StringVar(&c.LogLevel, "log-level", c.LogLevel, "debug, info, warn or error")
	fs.Func("unlock-from", "comma separated CIDRs allowed to unlock", func(v string) error {
		c.UnlockFrom = splitList(v)
		return nil
	})
	return fs
}

// Load resolves the configuration: defaults, then the flat file (from
// --config, VEIL_CONFIG or ./veil.toml when it exists), then VEIL_* variables,
// then the flags present in args. getenv is os.Getenv in production. The
// result is validated.
func Load(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	// Pass 1: parse flags into a scratch copy only to learn --config and which
	// flags were set.
	scratch := Defaults()
	fs := FlagSet("serve", &scratch)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg := Defaults()
	cfg.ConfigPath = getenv("VEIL_CONFIG")
	if set["config"] {
		cfg.ConfigPath = scratch.ConfigPath
	}
	path, explicit := cfg.ConfigPath, cfg.ConfigPath != ""
	if path == "" {
		path = DefaultConfigFile
	}
	if f, err := os.Open(path); err == nil {
		kv, perr := ParseFlat(f)
		f.Close()
		if perr != nil {
			return Config{}, fmt.Errorf("%s: %w", path, perr)
		}
		for k, v := range kv {
			if hint, envOnly := envOnlyKeys[k]; envOnly {
				return Config{}, fmt.Errorf("%s: %w: %s is not accepted in the config file; %s", path, ErrInvalid, k, hint)
			}
			if err := cfg.set(k, v); err != nil {
				return Config{}, fmt.Errorf("%s: %w", path, err)
			}
		}
		cfg.ConfigPath = path
	} else if explicit {
		return Config{}, fmt.Errorf("%w: cannot read %s: %v", ErrInvalid, path, err)
	}

	for _, k := range fileKeys {
		if v := getenv("VEIL_" + strings.ToUpper(k)); v != "" {
			if err := cfg.set(k, v); err != nil {
				return Config{}, err
			}
		}
	}

	// Pass 2: re-parse flags onto the merged config so only flags present in
	// args overwrite.
	fs2 := FlagSet("serve", &cfg)
	fs2.SetOutput(io.Discard)
	if err := fs2.Parse(args); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if cfg.ServiceKeyFile == "" {
		cfg.ServiceKeyFile = filepath.Join(cfg.DataDir, "service.key")
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks the resolved configuration. The TLS rule: a non loopback
// listen needs tls_cert and tls_key, or acme_host, or --insecure.
func (c Config) Validate() error {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("%w: listen %q must be host:port", ErrInvalid, c.Listen)
	}
	_ = host
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("%w: tls_cert and tls_key must be set together", ErrInvalid)
	}
	if !c.IsLoopback() && !c.HasTLS() && !c.Insecure {
		return fmt.Errorf("%w: listen %q is not a loopback address; set tls_cert and tls_key or acme_host, or pass --insecure behind a reverse proxy", ErrInvalid, c.Listen)
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: public_url %q must be an http or https URL", ErrInvalid, c.PublicURL)
		}
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("%w: log_level %q must be debug, info, warn or error", ErrInvalid, c.LogLevel)
	}
	for _, s := range c.UnlockFrom {
		if _, _, err := net.ParseCIDR(s); err != nil {
			if ip := net.ParseIP(s); ip == nil {
				return fmt.Errorf("%w: unlock_from entry %q is not a CIDR", ErrInvalid, s)
			}
		}
	}
	for _, l := range []struct{ name, val string }{{"smtp_listen", c.SMTPListen}, {"submission_listen", c.SubmissionListen}} {
		if l.val == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(l.val); err != nil {
			return fmt.Errorf("%w: %s %q must be host:port", ErrInvalid, l.name, l.val)
		}
	}
	if c.SMTPListen != "" && c.SMTPHostname == "" {
		return fmt.Errorf("%w: smtp_hostname is required when smtp_listen is set", ErrInvalid)
	}
	return nil
}

// HasTLS reports whether the HTTP listener will terminate TLS itself.
func (c Config) HasTLS() bool {
	return (c.TLSCert != "" && c.TLSKey != "") || c.ACMEHost != ""
}

// IsLoopback reports whether Listen binds only a loopback address (127/8,
// ::1 or the name localhost). An empty host binds every interface and is
// not loopback.
func (c Config) IsLoopback() bool {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return false
	}
	return IsLoopbackHost(host)
}

// IsLoopbackHost reports whether host is a loopback IP or "localhost".
func IsLoopbackHost(host string) bool {
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// UnlockNets parses UnlockFrom into networks. Bare IPs become /32 or /128.
// Validate has already rejected anything else.
func (c Config) UnlockNets() []*net.IPNet {
	var nets []*net.IPNet
	for _, s := range c.UnlockFrom {
		if _, n, err := net.ParseCIDR(s); err == nil {
			nets = append(nets, n)
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return nets
}

// Warnings lists configurations Validate accepts that are unsafe as they
// stand. veil serve logs each one at startup and GET /v1/doctor reports
// them (check "trust_proxy"), so the operator sees the problem before the
// first request rather than when setup, unlock_from or a rate limit
// misbehaves.
func (c Config) Warnings() []string {
	var out []string
	if c.Insecure && !c.TrustProxy {
		out = append(out, "insecure is set without trust_proxy; an insecure listener is only meant for a reverse proxy on the same host, so set trust_proxy = true (or VEIL_TRUST_PROXY=1) so the proxy's X-Forwarded-For and X-Forwarded-Proto are honored; without it every client looks like the proxy (loopback setup is disabled, unlock_from denies everyone and per IP limits share one key)")
	}
	return out
}

// SecureCookies reports whether session cookies carry the Secure attribute:
// always when the listener terminates TLS or binds a non loopback address;
// behind --insecure only when public_url is https and trust_proxy is on
// (section 4.8).
func (c Config) SecureCookies() bool {
	if c.HasTLS() {
		return true
	}
	if c.Insecure {
		return strings.HasPrefix(strings.ToLower(c.PublicURL), "https://") && c.TrustProxy
	}
	return !c.IsLoopback()
}

// ParseFlat parses the flat file grammar into key value strings. Strings keep
// their content with \" and \\ unescaped, integers and booleans are returned
// as their literal text.
func ParseFlat(r io.Reader) (map[string]string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("config: read: %w", err)
	}
	out := map[string]string{}
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			return nil, fmt.Errorf("%w: line %d: tables are not supported", ErrInvalid, i+1)
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("%w: line %d: expected key = value", ErrInvalid, i+1)
		}
		key := strings.TrimSpace(line[:eq])
		if key == "" || !validKey(key) {
			return nil, fmt.Errorf("%w: line %d: bad key %q", ErrInvalid, i+1, key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: line %d: duplicate key %q", ErrInvalid, i+1, key)
		}
		val, err := parseValue(strings.TrimSpace(line[eq+1:]))
		if err != nil {
			return nil, fmt.Errorf("%w: line %d: %v", ErrInvalid, i+1, err)
		}
		out[key] = val
	}
	return out, nil
}

func validKey(k string) bool {
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// parseValue handles "string" (with \" \\ \n \t escapes and a trailing
// comment), integers and true/false.
func parseValue(v string) (string, error) {
	if v == "" {
		return "", errors.New("missing value")
	}
	if v[0] == '"' {
		var b strings.Builder
		i := 1
		for ; i < len(v); i++ {
			c := v[i]
			if c == '\\' {
				if i+1 >= len(v) {
					return "", errors.New("unterminated escape")
				}
				i++
				switch v[i] {
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					return "", fmt.Errorf("unknown escape \\%c", v[i])
				}
				continue
			}
			if c == '"' {
				rest := strings.TrimSpace(v[i+1:])
				if rest != "" && !strings.HasPrefix(rest, "#") {
					return "", fmt.Errorf("unexpected text after string: %q", rest)
				}
				return b.String(), nil
			}
			b.WriteByte(c)
		}
		return "", errors.New("unterminated string")
	}
	if c := strings.IndexByte(v, '#'); c >= 0 {
		v = strings.TrimSpace(v[:c])
	}
	switch v {
	case "true", "false":
		return v, nil
	}
	if _, err := strconv.ParseInt(v, 10, 64); err == nil {
		return v, nil
	}
	return "", fmt.Errorf("value %q must be a quoted string, an integer or true/false", v)
}
