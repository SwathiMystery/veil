package e2e

// Shared harness for the integration tests of docs/SPEC.md section 15: the
// real server built in process from the same composition root as veil
// serve (app.Build plus httpapi.New), a temp data dir, an in-process relay
// stub (go-smtp server with a self signed certificate, STARTTLS and AUTH
// PLAIN) that records what veil hands it, a stub resolver that serves the
// DKIM keys of the test, and a fake Cloudflare API (fakecf_test.go).
//
// Every test drives the server through the public HTTP API with a session
// cookie, exactly like the web UI, and through the SMTP listener and the
// worker ingress exactly like a remote MTA or the Email Worker would.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	msgdkim "github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"

	"github.com/SwathiMystery/veil/internal/app"
	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/httpapi"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Test constants.
const (
	testPassword   = "correct horse battery staple"
	relayUser      = "relayuser"
	relayPassword  = "relay-s3cret"
	waitTimeout    = 15 * time.Second
	pollEvery      = 25 * time.Millisecond
	smtpHostname   = "mx.veil.e2e.test"
	publicURL      = "https://veil.e2e.test"
	publicHostName = "veil.e2e.test"
)

// syncBuffer is a goroutine safe bytes.Buffer for the server log.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// harness is one booted veil instance plus its stubs.
type harness struct {
	t      *testing.T
	ctx    context.Context
	cfg    config.Config
	svcs   *app.Services
	srv    *httptest.Server
	url    string
	client *http.Client
	cookie string
	relay  *relayStub
	stub   *dns.Stub
	cf     *fakeCF
	logs   *syncBuffer
	vault  *vault.Vault
	store  *store.Store
}

// newHarness boots the server. It does not run setup; call setupAndLogin.
func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	data := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenDir(ctx, data)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sk := make([]byte, 32)
	if _, err := rand.Read(sk); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	v, err := vault.New(vault.Options{Store: st, DataDir: data, ServiceKey: sk, Logger: log})
	if err != nil {
		t.Fatalf("vault: %v", err)
	}

	relay := startRelayStub(t)
	stub := dns.NewStub()
	prober := dns.NewProber(stub, 200*time.Millisecond, -1)
	cf := newFakeCF(t, "cf-test-token")

	srv := httptest.NewUnstartedServer(nil)
	listen := srv.Listener.Addr().String()

	cfg := config.Defaults()
	cfg.Listen = listen
	cfg.DataDir = data
	cfg.ServiceKeyFile = filepath.Join(data, "service.key")
	cfg.PublicURL = publicURL
	cfg.SMTPListen = "127.0.0.1:0"
	cfg.SMTPHostname = smtpHostname
	cfg.LogLevel = "info"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}

	deps := httpapi.Deps{Store: st, Vault: v, Logger: log}
	svcs, stop, err := app.Build(ctx, cfg, &deps, app.Options{
		Prober:            prober,
		CloudflareBaseURL: cf.URL(),
		RelayTLSConfig:    relay.clientTLS,
		LookupTXT: func(name string) ([]string, error) {
			return stub.LookupTXT(context.Background(), name)
		},
	})
	if err != nil {
		t.Fatalf("app.Build: %v", err)
	}
	srv.Config.Handler = httpapi.New(cfg, deps)
	srv.Start()

	h := &harness{
		t:      t,
		ctx:    ctx,
		cfg:    cfg,
		svcs:   svcs,
		srv:    srv,
		url:    srv.URL,
		client: &http.Client{Timeout: 10 * time.Second},
		relay:  relay,
		stub:   stub,
		cf:     cf,
		logs:   logs,
		vault:  v,
		store:  st,
	}
	t.Cleanup(func() {
		srv.Close()
		stop()
		v.Lock()
		st.Close()
		if strings.Contains(logs.String(), "level=ERROR") {
			t.Errorf("errors were logged during the run:\n%s", errorLines(logs.String()))
		}
	})
	return h
}

// errorLines keeps only the ERROR lines of a text log.
func errorLines(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "level=ERROR") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// smtpAddr is the bound address of the port 25 listener.
func (h *harness) smtpAddr() string { return h.svcs.SMTPAddr.String() }

// do performs one API request. A JSON body is marshalled; the session
// cookie and the CSRF request header are added when a session exists.
func (h *harness) do(method, path string, body any) (int, []byte, http.Header) {
	h.t.Helper()
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			h.t.Fatalf("marshal %s %s: %v", method, path, err)
		}
		rdr = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(h.ctx, method, h.url+path, rdr)
	if err != nil {
		h.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if h.cookie != "" {
		req.Header.Set("Cookie", auth.CookieName+"="+h.cookie)
	}
	if !auth.SafeMethod(method) {
		req.Header.Set(auth.RequestHeader, "1")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("%s %s: read: %v", method, path, err)
	}
	return resp.StatusCode, out, resp.Header
}

// call performs a request, requires wantStatus and decodes the body into
// out when out is not nil.
func (h *harness) call(method, path string, body any, wantStatus int, out any) {
	h.t.Helper()
	status, raw, _ := h.do(method, path, body)
	if status != wantStatus {
		h.t.Fatalf("%s %s: status %d, want %d\nbody: %s", method, path, status, wantStatus, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			h.t.Fatalf("%s %s: decode: %v\nbody: %s", method, path, err, raw)
		}
	}
}

// errorCode performs a request that must fail with wantStatus and returns
// the error code of the standard body.
func (h *harness) errorCode(method, path string, body any, wantStatus int) string {
	h.t.Helper()
	status, raw, _ := h.do(method, path, body)
	if status != wantStatus {
		h.t.Fatalf("%s %s: status %d, want %d\nbody: %s", method, path, status, wantStatus, raw)
	}
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		h.t.Fatalf("%s %s: error body %q is not the standard shape: %v", method, path, raw, err)
	}
	return e.Error.Code
}

// setupAndLogin runs POST /v1/setup with the Argon2 floor and logs in.
func (h *harness) setupAndLogin() {
	h.t.Helper()
	var setup struct {
		Initialized bool `json:"initialized"`
		NeedsToken  bool `json:"needs_token"`
	}
	h.call(http.MethodGet, "/v1/setup", nil, http.StatusOK, &setup)
	if setup.Initialized || setup.NeedsToken {
		h.t.Fatalf("fresh instance reports %+v", setup)
	}
	var created struct {
		RecoveryKey string `json:"recovery_key"`
	}
	h.call(http.MethodPost, "/v1/setup", map[string]any{
		"password": testPassword,
		"kdf":      map[string]int{"mem_kib": 19456, "time": 2},
	}, http.StatusCreated, &created)
	if len(created.RecoveryKey) < 40 {
		h.t.Fatalf("recovery key %q", created.RecoveryKey)
	}
	h.login()
}

// login opens a session and stores the cookie.
func (h *harness) login() {
	h.t.Helper()
	status, raw, hdr := h.do(http.MethodPost, "/v1/auth/login", map[string]string{"password": testPassword})
	if status != http.StatusOK {
		h.t.Fatalf("login: %d %s", status, raw)
	}
	resp := &http.Response{Header: hdr}
	for _, c := range resp.Cookies() {
		if c.Name == auth.CookieName && c.Value != "" {
			h.cookie = c.Value
		}
	}
	if h.cookie == "" {
		h.t.Fatalf("login set no %s cookie: %v", auth.CookieName, hdr)
	}
}

// configureRelay points egress at the relay stub through the settings API.
func (h *harness) configureRelay() {
	h.t.Helper()
	host, port := h.relay.hostPort()
	h.call(http.MethodPatch, "/v1/settings", map[string]any{
		"egress_mode":    "relay",
		"relay_host":     host,
		"relay_port":     port,
		"relay_username": relayUser,
		"relay_tls":      "starttls",
	}, http.StatusOK, nil)
	h.call(http.MethodPut, "/v1/secrets/relay_password", map[string]string{"value": relayPassword}, http.StatusNoContent, nil)
}

// domainResult is the 201 body of POST /v1/domains.
type domainResult struct {
	Domain struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		ReplyDomain  string `json:"reply_domain"`
		Backend      string `json:"backend"`
		DKIMSelector string `json:"dkim_selector"`
	} `json:"domain"`
	WorkerSecret string `json:"worker_secret"`
	DKIMRecord   *struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"dkim_record"`
}

// addDomain creates a domain and publishes its DKIM record on the stub
// resolver so the test can verify veil's signatures.
func (h *harness) addDomain(name, backend string) domainResult {
	h.t.Helper()
	var res domainResult
	h.call(http.MethodPost, "/v1/domains", map[string]string{"name": name, "backend": backend}, http.StatusCreated, &res)
	if res.Domain.ID == "" || res.Domain.Name != name || res.Domain.Backend != backend {
		h.t.Fatalf("domain created: %+v", res.Domain)
	}
	if res.DKIMRecord == nil || !strings.HasPrefix(res.DKIMRecord.Value, "v=DKIM1;") {
		h.t.Fatalf("domain %s came without a DKIM record: %+v", name, res.DKIMRecord)
	}
	wantName := res.Domain.DKIMSelector + "._domainkey." + name
	if res.DKIMRecord.Name != wantName {
		h.t.Fatalf("dkim record name %q, want %q", res.DKIMRecord.Name, wantName)
	}
	h.publishTXT(res.DKIMRecord.Name, res.DKIMRecord.Value)
	return res
}

// publishTXT adds a TXT record to the stub resolver.
func (h *harness) publishTXT(name, value string) {
	h.stub.TXTs[dns.Normalize(name)] = []string{value}
}

// destination is one row of GET /v1/destinations.
type destination struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Address      string `json:"address"`
	VerifiedAt   int64  `json:"verified_at"`
	CFVerifiedAt int64  `json:"cf_verified_at"`
	IsDefault    bool   `json:"is_default"`
}

// createDestination adds an email destination (unverified).
func (h *harness) createDestination(address string) destination {
	h.t.Helper()
	var d destination
	h.call(http.MethodPost, "/v1/destinations", map[string]string{"kind": "email", "address": address}, http.StatusCreated, &d)
	if d.ID == "" || d.Address != address || d.VerifiedAt != 0 {
		h.t.Fatalf("destination created: %+v", d)
	}
	return d
}

var reVerifyCode = regexp.MustCompile(`Your verification code: (\d{6})`)

// verifyDestinationByMail waits for the verification mail at the relay
// stub, reads the code out of it and posts it back.
func (h *harness) verifyDestinationByMail(d destination) destination {
	h.t.Helper()
	msg := h.relay.wait(h.t, func(m relayMsg) bool {
		return len(m.To) == 1 && m.To[0] == d.Address && strings.Contains(string(m.Data), "Your veil verification code is")
	})
	parsed := parseMessage(h.t, msg.Data)
	m := reVerifyCode.FindSubmatch(parsed.body)
	if m == nil {
		h.t.Fatalf("verification mail without a code:\n%s", msg.Data)
	}
	code := string(m[1])
	if !strings.Contains(parsed.header.Get("Subject"), code) {
		h.t.Errorf("verification subject %q does not carry the code %s", parsed.header.Get("Subject"), code)
	}
	if !strings.HasPrefix(msg.From, "noreply@") {
		h.t.Errorf("verification mail envelope from %q, want noreply@<domain>", msg.From)
	}
	// A wrong code is refused and counted; the right one verifies.
	wrong := "000000"
	if wrong == code {
		wrong = "999999"
	}
	if got := h.errorCode(http.MethodPost, "/v1/destinations/"+d.ID+"/verify", map[string]string{"code": wrong}, http.StatusUnprocessableEntity); got != "code_invalid" {
		h.t.Errorf("wrong code: error %q, want code_invalid", got)
	}
	var out destination
	h.call(http.MethodPost, "/v1/destinations/"+d.ID+"/verify", map[string]string{"code": code}, http.StatusOK, &out)
	if out.VerifiedAt == 0 {
		h.t.Fatalf("destination not verified after the right code: %+v", out)
	}
	return out
}

// identity is the subset of the identity detail the tests read.
type identity struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Alias *struct {
		ID            string `json:"id"`
		Address       string `json:"address"`
		Status        string `json:"status"`
		DomainBackend string `json:"domain_backend"`
	} `json:"alias"`
}

// createIdentity creates an identity with a masked email on the domain.
func (h *harness) createIdentity(host, domainID, destID string) identity {
	h.t.Helper()
	var it identity
	h.call(http.MethodPost, "/v1/identities", map[string]any{
		"host":           host,
		"want":           []string{"email"},
		"domain_id":      domainID,
		"destination_id": destID,
	}, http.StatusCreated, &it)
	if it.ID == "" || it.Alias == nil || it.Alias.Address == "" || it.Alias.Status != "active" {
		h.t.Fatalf("identity created without an active alias: %+v", it)
	}
	return it
}

// contact is one row of GET /v1/aliases/{id}/contacts.
type contact struct {
	ID           string `json:"id"`
	Address      string `json:"address"`
	Name         string `json:"name"`
	ReverseAlias string `json:"reverse_alias"`
	Status       string `json:"status"`
	NIn          int64  `json:"n_in"`
	NOut         int64  `json:"n_out"`
}

// contacts lists the contacts of an alias.
func (h *harness) contacts(aliasID string) []contact {
	h.t.Helper()
	var out []contact
	h.call(http.MethodGet, "/v1/aliases/"+aliasID+"/contacts", nil, http.StatusOK, &out)
	return out
}

// contactFor finds the contact of an alias by address.
func (h *harness) contactFor(aliasID, address string) contact {
	h.t.Helper()
	for _, c := range h.contacts(aliasID) {
		if c.Address == address {
			return c
		}
	}
	h.t.Fatalf("alias %s has no contact %s: %+v", aliasID, address, h.contacts(aliasID))
	return contact{}
}

// messageSummary is one item of GET /v1/messages.
type messageSummary struct {
	ID           string `json:"id"`
	AliasID      string `json:"alias_id"`
	AliasAddress string `json:"alias_address"`
	Contact      *struct {
		Address      string `json:"address"`
		Name         string `json:"name"`
		ReverseAlias string `json:"reverse_alias"`
	} `json:"contact"`
	Channel     string `json:"channel"`
	Direction   string `json:"direction"`
	Status      string `json:"status"`
	Subject     string `json:"subject"`
	Snippet     string `json:"snippet"`
	AuthResults string `json:"auth_results"`
	ReceivedAt  int64  `json:"received_at"`
}

// messages lists the inbox for an alias.
func (h *harness) messages(aliasID string) []messageSummary {
	h.t.Helper()
	var page struct {
		Items []messageSummary `json:"items"`
	}
	h.call(http.MethodGet, "/v1/messages?alias_id="+aliasID, nil, http.StatusOK, &page)
	return page.Items
}

// outboxRow is one row of GET /v1/outbox.
type outboxRow struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	AliasAddress string   `json:"alias_address"`
	EnvelopeTo   []string `json:"envelope_to"`
	Status       string   `json:"status"`
	Attempts     int      `json:"attempts"`
	LastError    string   `json:"last_error"`
}

// outbox lists the outbox.
func (h *harness) outbox() []outboxRow {
	h.t.Helper()
	var rows []outboxRow
	h.call(http.MethodGet, "/v1/outbox", nil, http.StatusOK, &rows)
	return rows
}

// waitFor polls cond until it is true or the timeout passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(pollEvery)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// smtpResult is the outcome of one SMTP transaction against the listener.
type smtpResult struct {
	// Stage is "rcpt" or "data" when the server refused at that step, ""
	// on success.
	Stage string
	Code  int
	Enh   gosmtp.EnhancedCode
	Text  string
	// QueueText is the 250 text after DATA on success.
	QueueText string
}

// smtpSend delivers raw to veil's listener like a remote MTA would.
func (h *harness) smtpSend(from string, to []string, raw []byte) smtpResult {
	h.t.Helper()
	c, err := gosmtp.Dial(h.smtpAddr())
	if err != nil {
		h.t.Fatalf("dial smtp: %v", err)
	}
	defer c.Close()
	if err := c.Hello("mail.sender.e2e.test"); err != nil {
		h.t.Fatalf("EHLO: %v", err)
	}
	if ok, _ := c.Extension("AUTH"); ok {
		h.t.Error("the port 25 listener must not advertise AUTH")
	}
	if err := c.Mail(from, nil); err != nil {
		h.t.Fatalf("MAIL FROM %s: %v", from, err)
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt, nil); err != nil {
			return smtpFailure("rcpt", err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return smtpFailure("data", err)
	}
	if _, err := w.Write(raw); err != nil {
		h.t.Fatalf("write DATA: %v", err)
	}
	resp, err := w.CloseWithResponse()
	if err != nil {
		return smtpFailure("data", err)
	}
	_ = c.Quit()
	return smtpResult{QueueText: resp.StatusText}
}

func smtpFailure(stage string, err error) smtpResult {
	var se *gosmtp.SMTPError
	if errors.As(err, &se) {
		return smtpResult{Stage: stage, Code: se.Code, Enh: se.EnhancedCode, Text: se.Message}
	}
	return smtpResult{Stage: stage, Code: -1, Text: err.Error()}
}

// relayMsg is one message the relay stub accepted.
type relayMsg struct {
	From string
	To   []string
	Data []byte
	// Authenticated is the AUTH PLAIN username the session used.
	Authenticated string
}

// relayStub is the in-process "provider" veil relays through.
type relayStub struct {
	srv       *gosmtp.Server
	addr      string
	clientTLS *tls.Config

	mu   sync.Mutex
	msgs []relayMsg
	// hooks
	rejectRcpt map[string]*gosmtp.SMTPError
}

type relaySession struct {
	s    *relayStub
	from string
	to   []string
	user string
}

func (s *relaySession) Reset()        { s.from, s.to = "", nil }
func (s *relaySession) Logout() error { return nil }

func (s *relaySession) AuthMechanisms() []string { return []string{sasl.Plain} }

func (s *relaySession) Auth(mech string) (sasl.Server, error) {
	if mech != sasl.Plain {
		return nil, gosmtp.ErrAuthUnknownMechanism
	}
	return sasl.NewPlainServer(func(identity, username, password string) error {
		if username != relayUser || password != relayPassword {
			return errors.New("bad credentials")
		}
		s.user = username
		return nil
	}), nil
}

func (s *relaySession) Mail(from string, _ *gosmtp.MailOptions) error {
	if s.user == "" {
		return gosmtp.ErrAuthRequired
	}
	s.from = from
	return nil
}

func (s *relaySession) Rcpt(to string, _ *gosmtp.RcptOptions) error {
	s.s.mu.Lock()
	rej := s.s.rejectRcpt[to]
	s.s.mu.Unlock()
	if rej != nil {
		return rej
	}
	s.to = append(s.to, to)
	return nil
}

func (s *relaySession) Data(r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.s.mu.Lock()
	defer s.s.mu.Unlock()
	s.s.msgs = append(s.s.msgs, relayMsg{From: s.from, To: append([]string(nil), s.to...), Data: b, Authenticated: s.user})
	return nil
}

// startRelayStub starts the relay on a random loopback port with STARTTLS.
func startRelayStub(t *testing.T) *relayStub {
	t.Helper()
	cert, pool := selfSigned(t)
	rs := &relayStub{rejectRcpt: map[string]*gosmtp.SMTPError{}}
	be := gosmtp.BackendFunc(func(c *gosmtp.Conn) (gosmtp.Session, error) {
		return &relaySession{s: rs}, nil
	})
	srv := gosmtp.NewServer(be)
	srv.Domain = "relay.e2e.test"
	srv.ReadTimeout = 20 * time.Second
	srv.WriteTimeout = 20 * time.Second
	srv.MaxMessageBytes = 30 << 20
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rs.srv = srv
	rs.addr = l.Addr().String()
	rs.clientTLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return rs
}

func (rs *relayStub) hostPort() (string, int) {
	host, port, err := net.SplitHostPort(rs.addr)
	if err != nil {
		panic(err)
	}
	p, _ := strconv.Atoi(port)
	return host, p
}

// messages returns a copy of everything accepted so far.
func (rs *relayStub) messages() []relayMsg {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]relayMsg(nil), rs.msgs...)
}

// count is the number of accepted messages.
func (rs *relayStub) count() int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return len(rs.msgs)
}

// wait blocks until a message matching pred arrives and returns it.
func (rs *relayStub) wait(t *testing.T, pred func(relayMsg) bool) relayMsg {
	t.Helper()
	var found relayMsg
	waitFor(t, "relay to receive a matching message", func() bool {
		for _, m := range rs.messages() {
			if pred(m) {
				found = m
				return true
			}
		}
		return false
	})
	return found
}

// selfSigned makes a throwaway certificate for 127.0.0.1.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay.e2e.test"},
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

// dkimKey is a test signing key for a sender domain (the stub Gmail).
type dkimKey struct {
	domain   string
	selector string
	key      *rsa.PrivateKey
}

// newDKIMKey generates a key and publishes it on the stub resolver.
func (h *harness) newDKIMKey(domain, selector string) dkimKey {
	h.t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		h.t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		h.t.Fatal(err)
	}
	h.publishTXT(selector+"._domainkey."+domain, "v=DKIM1; k=rsa; p="+base64.StdEncoding.EncodeToString(der))
	return dkimKey{domain: domain, selector: selector, key: key}
}

// sign prepends a DKIM-Signature (rsa-sha256, relaxed/relaxed) to raw.
func (k dkimKey) sign(t *testing.T, raw []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	err := msgdkim.Sign(&out, bytes.NewReader(raw), &msgdkim.SignOptions{
		Domain:                 k.domain,
		Selector:               k.selector,
		Signer:                 k.key,
		Hash:                   crypto.SHA256,
		HeaderCanonicalization: msgdkim.CanonicalizationRelaxed,
		BodyCanonicalization:   msgdkim.CanonicalizationRelaxed,
		HeaderKeys:             []string{"From", "To", "Cc", "Subject", "Date", "Message-ID", "In-Reply-To", "References"},
	})
	if err != nil {
		t.Fatalf("dkim sign: %v", err)
	}
	return out.Bytes()
}

// verifyDKIM checks every DKIM-Signature of raw against the stub resolver
// and requires exactly one passing signature for wantDomain.
func (h *harness) verifyDKIM(raw []byte, wantDomain string) {
	h.t.Helper()
	lookup := func(name string) ([]string, error) { return h.stub.LookupTXT(context.Background(), name) }
	vs, err := msgdkim.VerifyWithOptions(bytes.NewReader(raw), &msgdkim.VerifyOptions{LookupTXT: lookup})
	if err != nil {
		h.t.Fatalf("dkim verify: %v", err)
	}
	passes := 0
	for _, v := range vs {
		if v.Err != nil {
			h.t.Errorf("dkim signature d=%s failed: %v", v.Domain, v.Err)
			continue
		}
		if v.Domain != wantDomain {
			h.t.Errorf("dkim signature for d=%s, want only %s", v.Domain, wantDomain)
			continue
		}
		passes++
	}
	if passes != 1 {
		h.t.Errorf("%d passing DKIM signatures for %s, want 1", passes, wantDomain)
	}
}

// parsedMessage is a header block plus the exact body bytes.
type parsedMessage struct {
	header mail.Header
	body   []byte
}

// parseMessage splits raw with net/mail; the body is byte exact.
func parseMessage(t *testing.T, raw []byte) parsedMessage {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse message: %v\n%s", err, raw)
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		t.Fatal(err)
	}
	return parsedMessage{header: m.Header, body: body}
}

// address parses one mailbox header value.
func (p parsedMessage) address(t *testing.T, name string) *mail.Address {
	t.Helper()
	v := p.header.Get(name)
	if v == "" {
		t.Fatalf("header %s is missing", name)
	}
	a, err := mail.ParseAddress(v)
	if err != nil {
		t.Fatalf("header %s %q: %v", name, v, err)
	}
	return a
}

// absent fails when any of the headers is present.
func (p parsedMessage) absent(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if v := p.header.Get(n); v != "" {
			t.Errorf("header %s should have been removed, found %q", n, v)
		}
	}
}

// absentPrefix fails when any header key starts with prefix.
func (p parsedMessage) absentPrefix(t *testing.T, prefix string) {
	t.Helper()
	lp := strings.ToLower(prefix)
	for k := range p.header {
		if strings.HasPrefix(strings.ToLower(k), lp) {
			t.Errorf("header %s should have been removed, found %q", k, p.header.Get(k))
		}
	}
}

// bodyOf returns the body bytes of a raw message (what follows the first
// blank line), for byte identical comparisons.
func bodyOf(raw []byte) []byte {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[i+4:]
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return raw[i+2:]
	}
	return nil
}

// crlf joins lines with CRLF and ends with CRLF.
func crlf(lines ...string) []byte {
	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}

// storeMail is the message a shop sends to an alias: it carries every
// header section 7.7 strips, a forged (x at y) suffix in the display name
// and a Reply-To that differs from the sender.
func storeMail(alias, msgID, subject string) []byte {
	return crlf(
		"Return-Path: <bounce-123@mail.store.e2e.test>",
		"Received: from app01.store.e2e.test (localhost [127.0.0.1])",
		"\tby mail.store.e2e.test with ESMTP id def456;",
		"\tMon, 01 Dec 2025 09:59:58 +0000",
		"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=store.e2e.test; s=sel1;",
		"\th=from:to:subject:date:message-id; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;",
		"\tb=invalidsignaturebytes==",
		"ARC-Seal: i=1; a=rsa-sha256; t=1733046000; cv=none; d=store.e2e.test; s=arc; b=xx",
		"ARC-Message-Signature: i=1; a=rsa-sha256; d=store.e2e.test; s=arc; b=yy",
		"ARC-Authentication-Results: i=1; mx.store.e2e.test; spf=pass",
		"Authentication-Results: "+publicHostName+"; dkim=pass header.d=forged.example",
		"Authentication-Results: mx.other.example; spf=pass smtp.mailfrom=store.e2e.test",
		"Received-SPF: pass (mail.store.e2e.test: domain of bounce-123@mail.store.e2e.test designates 192.0.2.10 as permitted sender)",
		"X-Original-To: "+alias,
		"X-Original-Sender: jane@store.e2e.test",
		"Disposition-Notification-To: jane@store.e2e.test",
		"Sender: bounce-123@mail.store.e2e.test",
		"From: \"Jane Doe (security at bank.example)\" <jane@store.e2e.test>",
		"Reply-To: Support Team <support@store.e2e.test>",
		"To: "+alias,
		"Subject: "+subject,
		"Date: Mon, 01 Dec 2025 09:59:58 +0000",
		"Message-ID: <"+msgID+">",
		"List-Unsubscribe: <mailto:unsub@store.e2e.test>",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: 8bit",
		"",
		"Hello,",
		"",
		"your order 4711 has shipped and should arrive on Wednesday.",
		"",
		"Regards,",
		"Jane",
	)
}

// gmailReply is what the destination mailbox sends back to the reverse
// alias: provider headers that must be scrubbed, the reverse alias and the
// owner's own address in the body, threading headers to preserve.
func gmailReply(owner, reverseAlias, inReplyTo, msgID string) []byte {
	return crlf(
		"Received: by mail-sor-f41.gmail.e2e.test with SMTP id x1; Wed, 03 Dec 2025 11:59:59 +0000",
		"Return-Path: <"+owner+">",
		"X-Google-DKIM-Signature: v=1; a=rsa-sha256; d=1e100.example; b=zz",
		"X-Google-Smtp-Source: ABC",
		"X-Mailer: Apple Mail (2.3774)",
		"User-Agent: Mozilla Thunderbird",
		"X-Originating-IP: [203.0.113.7]",
		"Disposition-Notification-To: "+owner,
		"Sender: "+owner,
		"From: Owner Person <"+owner+">",
		"To: \"Jane Doe (jane at store.e2e.test)\" <"+reverseAlias+">",
		"Subject: Re: Your order 4711 has shipped",
		"Date: Wed, 03 Dec 2025 11:59:59 +0000",
		"Message-ID: <"+msgID+">",
		"In-Reply-To: <"+inReplyTo+">",
		"References: <"+inReplyTo+">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: 7bit",
		"",
		"Thanks Jane, Wednesday works.",
		"",
		"You wrote to "+reverseAlias+" and you can reach me at "+owner+".",
		"",
		"Owner",
	)
}

// textBody decodes the text/plain content of a message built by veil:
// a single part or the first text/plain part of a multipart body, with
// quoted-printable and base64 transfer encodings undone.
func textBody(t *testing.T, p parsedMessage) string {
	t.Helper()
	mt, params, err := mime.ParseMediaType(p.header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("content type %q: %v", p.header.Get("Content-Type"), err)
	}
	if !strings.HasPrefix(mt, "multipart/") {
		return decodeTransfer(t, p.header.Get("Content-Transfer-Encoding"), p.body)
	}
	mr := multipart.NewReader(bytes.NewReader(p.body), params["boundary"])
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("multipart: %v", err)
		}
		pmt, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		if pmt == "text/plain" {
			return decodeTransfer(t, part.Header.Get("Content-Transfer-Encoding"), data)
		}
		if strings.HasPrefix(pmt, "multipart/") {
			inner := parsedMessage{header: mail.Header{"Content-Type": {part.Header.Get("Content-Type")}}, body: data}
			if s := textBody(t, inner); s != "" {
				return s
			}
		}
	}
	t.Fatalf("no text/plain part in:\n%s", p.body)
	return ""
}

func decodeTransfer(t *testing.T, enc string, data []byte) string {
	t.Helper()
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data)))
		if err != nil {
			t.Fatalf("quoted-printable: %v", err)
		}
		return string(out)
	case "base64":
		out, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(bytes.Join(bytes.Fields(data), nil))))
		if err != nil {
			t.Fatalf("base64: %v", err)
		}
		return string(out)
	}
	return string(data)
}
