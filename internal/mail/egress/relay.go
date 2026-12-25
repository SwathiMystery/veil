package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Relay errors.
var (
	// ErrNoEgress is returned by the sender factory when egress_mode is none
	// or the relay settings are incomplete. The outbox then claims nothing
	// and leaves the queue as it is, so mail waits for the configuration
	// without spending its retry budget.
	ErrNoEgress = errors.New("egress: not configured")
	// ErrAuthNotSupported means the relay advertised neither PLAIN nor LOGIN
	// although credentials are configured.
	ErrAuthNotSupported = errors.New("egress: relay offers no supported AUTH mechanism")
)

// DefaultTimeout bounds one relay session (dial, TLS, AUTH, transfer).
const DefaultTimeout = 2 * time.Minute

// RelayConfig is the authenticated SMTP relay of section 7.5.
type RelayConfig struct {
	Host string
	Port int
	// Username and Password are sent with AUTH PLAIN, or AUTH LOGIN when the
	// relay offers only that. Both empty means no AUTH.
	Username string
	Password string
	// TLS is RelayStartTLS (STARTTLS after EHLO, port 587 style) or
	// RelayImplicit (TLS from the first byte, port 465 style).
	TLS string
	// Hostname is the EHLO name; "" falls back to os.Hostname.
	Hostname string
	// Timeout for one delivery; 0 means DefaultTimeout.
	Timeout time.Duration
	// TLSConfig overrides the client TLS settings (tests pin a self signed
	// server); nil verifies Host with the system roots.
	TLSConfig *tls.Config
	// Signs mirrors relay_signs: the relay DKIM signs for the domain, so
	// the outbox skips its own signature.
	Signs bool
}

// Addr is host:port.
func (c RelayConfig) Addr() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

// Validate checks the fields the relay cannot do without.
func (c RelayConfig) Validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("%w: relay_host is empty", ErrNoEgress)
	}
	if c.Port <= 0 || c.Port > 65535 {
		return fmt.Errorf("%w: relay_port %d is out of range", ErrNoEgress, c.Port)
	}
	switch c.TLS {
	case RelayStartTLS, RelayImplicit:
	default:
		return fmt.Errorf("%w: relay_tls must be starttls or implicit", ErrNoEgress)
	}
	return nil
}

// Relay is the relay Sender. One value is safe for concurrent use; every
// Send opens its own connection.
type Relay struct {
	cfg RelayConfig
}

// NewRelay builds a relay sender. It does not connect.
func NewRelay(cfg RelayConfig) (*Relay, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "localhost"
		}
	}
	return &Relay{cfg: cfg}, nil
}

// Config returns the configuration the relay was built with (password
// included; callers must not log it).
func (r *Relay) Config() RelayConfig { return r.cfg }

// Send delivers raw with the given envelope. permanent is true for a 5xx
// reply to MAIL, RCPT or DATA. Connection, TLS, EHLO and AUTH failures are
// reported as temporary because they describe the relay or its
// configuration rather than the message; the outbox retries them on the
// Backoff schedule and gives up after 24 hours.
func (r *Relay) Send(ctx context.Context, env Envelope, raw []byte) (permanent bool, err error) {
	if env.From == "" {
		return true, errors.New("egress: empty envelope from")
	}
	if len(env.To) == 0 {
		return true, errors.New("egress: no envelope recipients")
	}
	sess, err := r.connect(ctx)
	if err != nil {
		return false, err
	}
	defer sess.Close()
	c := sess.c
	if err := r.auth(c); err != nil {
		return false, err
	}
	var opts *smtp.MailOptions
	if !isASCII(env.From) || !allASCII(env.To) {
		opts = &smtp.MailOptions{UTF8: true}
	}
	if err := c.Mail(env.From, opts); err != nil {
		return Classify(err), fmt.Errorf("egress: MAIL FROM: %w", err)
	}
	for _, to := range env.To {
		if err := c.Rcpt(to, nil); err != nil {
			return Classify(err), fmt.Errorf("egress: RCPT TO %s: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return Classify(err), fmt.Errorf("egress: DATA: %w", err)
	}
	if _, err := w.Write(raw); err != nil {
		_ = w.Close()
		return false, fmt.Errorf("egress: write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return Classify(err), fmt.Errorf("egress: end of data: %w", err)
	}
	_ = c.Quit()
	return false, nil
}

// Test connects, negotiates TLS and authenticates, then quits. It is the
// doctor's "egress login" check and never sends a message.
func (r *Relay) Test(ctx context.Context) error {
	sess, err := r.connect(ctx)
	if err != nil {
		return err
	}
	defer sess.Close()
	if err := r.auth(sess.c); err != nil {
		return err
	}
	return sess.c.Quit()
}

// session is one open relay connection plus the cancel that releases its
// context watcher.
type session struct {
	c      *smtp.Client
	cancel context.CancelFunc
}

func (s *session) Close() {
	_ = s.c.Close()
	s.cancel()
}

// connect dials with the context deadline, upgrades to TLS as configured and
// says EHLO. The returned session must be closed by the caller.
func (r *Relay) connect(ctx context.Context) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", r.cfg.Addr())
	if err != nil {
		cancel()
		return nil, fmt.Errorf("egress: dial %s: %w", r.cfg.Addr(), err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Close the socket when the context ends so a stuck relay cannot hold
	// the worker past its deadline. cancel() (via session.Close) ends the
	// watcher.
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	fail := func(err error) (*session, error) {
		cancel()
		return nil, err
	}
	tlsCfg := r.tlsConfig()
	var c *smtp.Client
	switch r.cfg.TLS {
	case RelayImplicit:
		tconn := tls.Client(conn, tlsCfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			return fail(fmt.Errorf("egress: tls handshake with %s: %w", r.cfg.Addr(), err))
		}
		c = smtp.NewClient(tconn)
	default:
		// go-smtp greets and says EHLO as "localhost" before STARTTLS; the
		// Hello below repeats EHLO with our name over the encrypted channel,
		// which is the EHLO the relay keeps.
		c, err = smtp.NewClientStartTLS(conn, tlsCfg)
		if err != nil {
			return fail(fmt.Errorf("egress: STARTTLS with %s: %w", r.cfg.Addr(), err))
		}
	}
	if err := c.Hello(r.cfg.Hostname); err != nil {
		c.Close()
		return fail(fmt.Errorf("egress: EHLO: %w", err))
	}
	return &session{c: c, cancel: cancel}, nil
}

func (r *Relay) tlsConfig() *tls.Config {
	if r.cfg.TLSConfig != nil {
		cfg := r.cfg.TLSConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = r.cfg.Host
		}
		return cfg
	}
	return &tls.Config{ServerName: r.cfg.Host, MinVersion: tls.VersionTLS12}
}

// auth runs AUTH PLAIN, falling back to LOGIN, when credentials are set.
func (r *Relay) auth(c *smtp.Client) error {
	if r.cfg.Username == "" && r.cfg.Password == "" {
		return nil
	}
	if ok, _ := c.Extension("AUTH"); !ok {
		return fmt.Errorf("%w: AUTH not advertised", ErrAuthNotSupported)
	}
	var mech sasl.Client
	switch {
	case c.SupportsAuth(sasl.Plain):
		mech = sasl.NewPlainClient("", r.cfg.Username, r.cfg.Password)
	case c.SupportsAuth(sasl.Login):
		mech = sasl.NewLoginClient(r.cfg.Username, r.cfg.Password)
	default:
		return ErrAuthNotSupported
	}
	if err := c.Auth(mech); err != nil {
		return fmt.Errorf("egress: AUTH: %w", err)
	}
	return nil
}

// Classify reports whether err is a permanent SMTP failure: a *smtp.SMTPError
// with a 5xx code. Everything else (4xx, network, timeout, TLS) is
// temporary.
func Classify(err error) (permanent bool) {
	var se *smtp.SMTPError
	if errors.As(err, &se) {
		return se.Code/100 == 5
	}
	return false
}

// SMTPCode extracts the reply code from err, 0 when it is not an SMTP
// error.
func SMTPCode(err error) int {
	var se *smtp.SMTPError
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}

// SecretDecrypter decrypts S class blobs; *vault.Vault satisfies it.
type SecretDecrypter interface {
	DecS(table, id, col string, blob []byte) ([]byte, error)
}

// LoadRelayConfig reads egress_mode, relay_host, relay_port, relay_username,
// relay_tls and relay_signs from the setting table and relay_password from
// the secret table. It returns ErrNoEgress (wrapped) when egress_mode is
// none or unset, or when the relay settings are incomplete. ModeDirect is
// R2 and is reported as not implemented.
func LoadRelayConfig(ctx context.Context, q store.Querier, dec SecretDecrypter, hostname string) (RelayConfig, error) {
	settings, err := readSettings(ctx, q,
		model.SettingEgressMode, model.SettingRelayHost, model.SettingRelayPort,
		model.SettingRelayUsername, model.SettingRelayTLS, model.SettingRelaySigns)
	if err != nil {
		return RelayConfig{}, err
	}
	switch settings[model.SettingEgressMode] {
	case ModeRelay:
	case ModeDirect:
		return RelayConfig{}, fmt.Errorf("%w: direct egress is not available in this release", ErrNoEgress)
	default:
		return RelayConfig{}, fmt.Errorf("%w: egress_mode is %q", ErrNoEgress, settings[model.SettingEgressMode])
	}
	cfg := RelayConfig{
		Host:     strings.TrimSpace(settings[model.SettingRelayHost]),
		Username: settings[model.SettingRelayUsername],
		TLS:      settings[model.SettingRelayTLS],
		Hostname: hostname,
		Signs:    settings[model.SettingRelaySigns] == "1",
	}
	if p := strings.TrimSpace(settings[model.SettingRelayPort]); p != "" {
		cfg.Port, err = strconv.Atoi(p)
		if err != nil {
			return RelayConfig{}, fmt.Errorf("%w: relay_port %q is not a number", ErrNoEgress, p)
		}
	}
	if cfg.TLS == "" {
		if cfg.Port == 465 {
			cfg.TLS = RelayImplicit
		} else {
			cfg.TLS = RelayStartTLS
		}
	}
	if cfg.Port == 0 {
		if cfg.TLS == RelayImplicit {
			cfg.Port = 465
		} else {
			cfg.Port = 587
		}
	}
	pw, err := readSecret(ctx, q, dec, model.SecretRelayPassword)
	if err != nil {
		return RelayConfig{}, err
	}
	cfg.Password = pw
	if err := cfg.Validate(); err != nil {
		return RelayConfig{}, err
	}
	return cfg, nil
}

// readSettings fetches the named setting rows; missing keys are "".
func readSettings(ctx context.Context, q store.Querier, keys ...string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[k] = ""
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM setting WHERE key IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("egress: read settings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("egress: read settings: %w", err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("egress: read settings: %w", err)
	}
	return out, nil
}

// readSecret decrypts one S class secret, "" when absent.
func readSecret(ctx context.Context, q store.Querier, dec SecretDecrypter, key string) (string, error) {
	var blob []byte
	err := q.QueryRowContext(ctx, `SELECT value_senc FROM secret WHERE key = ?`, key).Scan(&blob)
	if err != nil {
		if store.IsNoRows(err) {
			return "", nil
		}
		return "", fmt.Errorf("egress: read secret %s: %w", key, err)
	}
	if dec == nil {
		return "", fmt.Errorf("egress: secret %s is set but no decrypter is configured", key)
	}
	pt, err := dec.DecS("secret", key, "value_senc", blob)
	if err != nil {
		return "", fmt.Errorf("egress: decrypt secret %s: %w", key, err)
	}
	return string(bytes.TrimRight(pt, "\r\n")), nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func allASCII(ss []string) bool {
	for _, s := range ss {
		if !isASCII(s) {
			return false
		}
	}
	return true
}
