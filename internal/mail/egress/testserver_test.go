package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// recMsg is one message the test relay accepted.
type recMsg struct {
	From string
	To   []string
	Data []byte
}

// recServer is an in-process go-smtp server that records AUTH exchanges
// and envelopes and can be told to reject recipients or data.
type recServer struct {
	t      *testing.T
	srv    *smtp.Server
	addr   string
	tlsCfg *tls.Config // client side config trusting the server cert

	mu          sync.Mutex
	auths       []string // "PLAIN user pass", "LOGIN user pass"
	msgs        []recMsg
	mechs       []string
	user, pass  string
	rejectRcpt  map[string]*smtp.SMTPError
	rejectData  *smtp.SMTPError
	requireAuth bool
}

type recSession struct {
	s    *recServer
	from string
	to   []string
	auth bool
}

func (s *recSession) Reset()        { s.from, s.to = "", nil }
func (s *recSession) Logout() error { return nil }

func (s *recSession) AuthMechanisms() []string { return s.s.mechs }

func (s *recSession) Auth(mech string) (sasl.Server, error) {
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			s.s.mu.Lock()
			s.s.auths = append(s.s.auths, "PLAIN "+username+" "+password)
			s.s.mu.Unlock()
			if username != s.s.user || password != s.s.pass {
				return errors.New("bad credentials")
			}
			s.auth = true
			return nil
		}), nil
	case sasl.Login:
		return &loginServer{s: s}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}

// loginServer is a minimal AUTH LOGIN server (go-sasl ships only the client).
type loginServer struct {
	s     *recSession
	step  int
	user  string
	paswd string
}

func (l *loginServer) Next(response []byte) ([]byte, bool, error) {
	switch l.step {
	case 0:
		l.step++
		if len(response) > 0 { // initial response carries the username
			l.user = string(response)
			l.step++
			return []byte("Password:"), false, nil
		}
		return []byte("Username:"), false, nil
	case 1:
		l.user = string(response)
		l.step++
		return []byte("Password:"), false, nil
	default:
		l.paswd = string(response)
		l.s.s.mu.Lock()
		l.s.s.auths = append(l.s.s.auths, "LOGIN "+l.user+" "+l.paswd)
		l.s.s.mu.Unlock()
		if l.user != l.s.s.user || l.paswd != l.s.s.pass {
			return nil, true, errors.New("bad credentials")
		}
		l.s.auth = true
		return nil, true, nil
	}
}

func (s *recSession) Mail(from string, _ *smtp.MailOptions) error {
	if s.s.requireAuth && !s.auth {
		return smtp.ErrAuthRequired
	}
	s.from = from
	return nil
}

func (s *recSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.s.mu.Lock()
	rej := s.s.rejectRcpt[to]
	s.s.mu.Unlock()
	if rej != nil {
		return rej
	}
	s.to = append(s.to, to)
	return nil
}

func (s *recSession) Data(r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.s.mu.Lock()
	defer s.s.mu.Unlock()
	if s.s.rejectData != nil {
		return s.s.rejectData
	}
	s.s.msgs = append(s.s.msgs, recMsg{From: s.from, To: append([]string(nil), s.to...), Data: b})
	return nil
}

// startServer starts the recording relay. implicit selects TLS from the
// first byte; otherwise STARTTLS is offered. mechs are the advertised AUTH
// mechanisms (nil means no AUTH).
func startServer(t *testing.T, implicit bool, mechs []string) *recServer {
	t.Helper()
	cert, pool := selfSigned(t)
	rs := &recServer{t: t, mechs: mechs, user: "relayuser", pass: "s3cret", rejectRcpt: map[string]*smtp.SMTPError{}}
	be := smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) {
		return &recSession{s: rs}, nil
	})
	srv := smtp.NewServer(be)
	srv.Domain = "relay.test"
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 10 * time.Second
	srv.AllowInsecureAuth = true
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if !implicit {
		srv.TLSConfig = serverTLS
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if implicit {
		l = tls.NewListener(l, serverTLS)
	}
	rs.srv = srv
	rs.addr = l.Addr().String()
	rs.tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return rs
}

func (rs *recServer) hostPort(t *testing.T) (string, int) {
	t.Helper()
	host, port, err := net.SplitHostPort(rs.addr)
	if err != nil {
		t.Fatal(err)
	}
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	return host, p
}

func (rs *recServer) relay(t *testing.T, implicit bool, user, pass string) *Relay {
	t.Helper()
	host, port := rs.hostPort(t)
	mode := RelayStartTLS
	if implicit {
		mode = RelayImplicit
	}
	r, err := NewRelay(RelayConfig{Host: host, Port: port, Username: user, Password: pass, TLS: mode,
		Hostname: "veil.test", Timeout: 10 * time.Second, TLSConfig: rs.tlsCfg})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	return r
}

func (rs *recServer) messages() []recMsg {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]recMsg(nil), rs.msgs...)
}

func (rs *recServer) authLog() []string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]string(nil), rs.auths...)
}

// selfSigned makes a throwaway cert for 127.0.0.1 and localhost.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// testCrypter uses the real vault for S class and a plain V key for Enc,
// since Vault.Enc is still a stub while the vault step lands.
type testCrypter struct {
	v   *vault.Vault
	key []byte
}

func (c *testCrypter) EncS(table, id, col string, pt []byte) ([]byte, error) {
	return c.v.EncS(table, id, col, pt)
}
func (c *testCrypter) DecS(table, id, col string, blob []byte) ([]byte, error) {
	return c.v.DecS(table, id, col, blob)
}
func (c *testCrypter) Enc(table, id, col string, pt []byte) ([]byte, error) {
	return crypto.Wrap(c.key, pt, crypto.AAD(table, id, col))
}
func (c *testCrypter) Dec(table, id, col string, blob []byte) ([]byte, error) {
	return crypto.Unwrap(c.key, blob, crypto.AAD(table, id, col))
}

// fixture is a store with one domain, one verified destination, one
// identity and one alias.
type fixture struct {
	st      *store.Store
	cr      *testCrypter
	domain  string
	destID  string
	destAdr string
	identID string
	aliasID string
	aliasAd string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sk := make([]byte, crypto.KeySize)
	if _, err := rand.Read(sk); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(vault.Options{Store: st, DataDir: t.TempDir(), ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	vk, err := crypto.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{st: st, cr: &testCrypter{v: v, key: vk}, domain: "alias.test"}
	now := time.Now().Unix()
	domID := ids.New()
	f.destID = ids.New()
	f.destAdr = "owner@inbox.test"
	f.identID = ids.New()
	f.aliasID = ids.New()
	f.aliasAd = "shop@" + f.domain
	mustExec(t, st, `INSERT INTO domain (id, name, reply_domain, backend, created_at) VALUES (?, ?, ?, 'native_smtp', ?)`, domID, f.domain, f.domain, now)
	mustExec(t, st, `INSERT INTO destination (id, kind, address, verified_at, is_default, created_at) VALUES (?, 'email', ?, ?, 1, ?)`, f.destID, f.destAdr, now, now)
	mustExec(t, st, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?, X'00', X'00', ?, ?)`, f.identID, now, now)
	mustExec(t, st, `INSERT INTO alias (id, identity_id, domain_id, local_part, address, format, destination_id, created_at, updated_at)
		VALUES (?, ?, ?, 'shop', ?, 'custom', ?, ?, ?)`, f.aliasID, f.identID, domID, f.aliasAd, f.destID, now, now)
	return f
}

func mustExec(t *testing.T, st *store.Store, q string, args ...any) {
	t.Helper()
	if _, err := st.DB.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("exec %s: %v", q, err)
	}
}

// insertMessage adds a stored inbound message row for the alias and returns
// its id.
func (f *fixture) insertMessage(t *testing.T, status string) string {
	t.Helper()
	id := ids.New()
	mustExec(t, f.st, `INSERT INTO message (id, alias_id, channel, direction, status, source, received_at) VALUES (?, ?, 'email', 'in', ?, 'smtp', ?)`,
		id, f.aliasID, status, time.Now().Unix())
	return id
}

func (f *fixture) scalar(t *testing.T, q string, args ...any) any {
	t.Helper()
	var v any
	if err := f.st.DB.QueryRowContext(context.Background(), q, args...).Scan(&v); err != nil {
		t.Fatalf("scalar %s: %v", q, err)
	}
	return v
}

func (f *fixture) int(t *testing.T, q string, args ...any) int64 {
	t.Helper()
	v := f.scalar(t, q, args...)
	switch x := v.(type) {
	case int64:
		return x
	case nil:
		return 0
	default:
		t.Fatalf("scalar %s: %T", q, v)
		return 0
	}
}

func (f *fixture) str(t *testing.T, q string, args ...any) string {
	t.Helper()
	v := f.scalar(t, q, args...)
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case nil:
		return ""
	default:
		t.Fatalf("scalar %s: %T", q, v)
		return ""
	}
}

// fakeSender records envelopes and returns scripted results.
type fakeSender struct {
	mu    sync.Mutex
	sent  []Envelope
	raws  [][]byte
	fail  error
	perm  bool
	signs bool
}

func (s *fakeSender) Send(_ context.Context, env Envelope, raw []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.perm, s.fail
	}
	s.sent = append(s.sent, env)
	s.raws = append(s.raws, bytes.Clone(raw))
	return false, nil
}

func (s *fakeSender) Signs() bool { return s.signs }

func (s *fakeSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var _ model.Outbox // keep model imported for fixtures that only use constants
