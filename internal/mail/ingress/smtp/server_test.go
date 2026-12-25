package smtp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gosmtp "github.com/emersion/go-smtp"

	"github.com/SwathiMystery/veil/internal/mail"
)

// fakePipeline decides RCPT from a table keyed by the normalized address and
// records every Handle call. handleErr and handleDec control DATA.
type fakePipeline struct {
	mu        sync.Mutex
	rcpt      map[string]rcptRule
	resolved  []string
	handled   []mail.Inbound
	handleDec mail.Decision
	handleTxt string
	handleErr error
	// committed is set when Handle returns; the test checks the 250 came after.
	committed time.Time
	delay     time.Duration
}

type rcptRule struct {
	dec  mail.Decision
	text string
}

func newFake() *fakePipeline {
	return &fakePipeline{rcpt: map[string]rcptRule{
		"shop.k7q2@alias.example":    {mail.Accept, ""},
		"news.x1y2@alias.example":    {mail.Accept, ""},
		"off.a1b2@alias.example":     {mail.Accept, ""}, // disabled: accepted, discarded after DATA
		"gone.c3d4@alias.example":    {mail.Reject550, "5.1.1 No such address"},
		"busy.e5f6@alias.example":    {mail.TempFail451, "4.7.1 Rate limit, try later"},
		"user@xn--bcher-kva.example": {mail.Accept, ""},
	}}
}

func (f *fakePipeline) ResolveRecipient(_ context.Context, address string) (mail.Target, mail.Decision, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolved = append(f.resolved, address)
	_, domain, _ := strings.Cut(address, "@")
	if domain != "alias.example" && domain != "xn--bcher-kva.example" {
		return mail.Target{}, mail.Reject550, "5.7.1 Relay not permitted"
	}
	if r, ok := f.rcpt[address]; ok {
		return mail.Target{Address: address}, r.dec, r.text
	}
	return mail.Target{}, mail.Reject550, "5.1.1 No such address"
}

func (f *fakePipeline) Handle(_ context.Context, in mail.Inbound) (mail.Decision, string, error) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handled = append(f.handled, in)
	f.committed = time.Now()
	return f.handleDec, f.handleTxt, f.handleErr
}

func (f *fakePipeline) handledCopy() []mail.Inbound {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]mail.Inbound(nil), f.handled...)
}

func (f *fakePipeline) resolvedCopy() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.resolved...)
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// startServer serves on a random loopback port and returns the address.
func startServer(t *testing.T, p mail.Pipeline, tune func(*Options)) string {
	t.Helper()
	opts := Options{Hostname: "mx.test", Pipeline: p, Logger: quietLogger(), HandleTimeout: 5 * time.Second}
	if tune != nil {
		tune(&opts)
	}
	s, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Shutdown(ctx)
		_ = s.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Serve did not return")
		}
	})
	return ln.Addr().String()
}

func dial(t *testing.T, addr string) *gosmtp.Client {
	t.Helper()
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := c.Hello("client.test"); err != nil {
		t.Fatalf("hello: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "testdata", "ingress", "simple.eml"))
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return b
}

// smtpErr extracts code and enhanced code from a client error.
func smtpErr(t *testing.T, err error) *gosmtp.SMTPError {
	t.Helper()
	var se *gosmtp.SMTPError
	if !errors.As(err, &se) {
		t.Fatalf("expected SMTPError, got %T %v", err, err)
	}
	return se
}

func TestRcptMatrix(t *testing.T) {
	fp := newFake()
	addr := startServer(t, fp, nil)

	cases := []struct {
		name string
		to   string
		code int
		enh  gosmtp.EnhancedCode
		msg  string
	}{
		{"foreign domain", "someone@gmail.com", 550, gosmtp.EnhancedCode{5, 7, 1}, "Relay not permitted"},
		{"unknown", "nobody@alias.example", 550, gosmtp.EnhancedCode{5, 1, 1}, "No such address"},
		{"deleted", "gone.c3d4@alias.example", 550, gosmtp.EnhancedCode{5, 1, 1}, "No such address"},
		{"disabled accepted at rcpt", "off.a1b2@alias.example", 250, gosmtp.EnhancedCode{}, ""},
		{"rate limited", "busy.e5f6@alias.example", 450, gosmtp.EnhancedCode{4, 7, 1}, "Rate limit, try later"},
		{"active", "Shop.K7Q2@Alias.Example", 250, gosmtp.EnhancedCode{}, ""},
		{"bad domain label", "user@-bad-.example", 550, gosmtp.EnhancedCode{5, 1, 3}, "Bad recipient address syntax"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dial(t, addr)
			if err := c.Mail("sender@store.example", nil); err != nil {
				t.Fatalf("mail: %v", err)
			}
			err := c.Rcpt(tc.to, nil)
			if tc.code == 250 {
				if err != nil {
					t.Fatalf("rcpt %s: unexpected %v", tc.to, err)
				}
				return
			}
			se := smtpErr(t, err)
			if se.Code != tc.code || se.EnhancedCode != tc.enh || !strings.Contains(se.Message, tc.msg) {
				t.Fatalf("rcpt %s: got %d %v %q, want %d %v %q", tc.to, se.Code, se.EnhancedCode, se.Message, tc.code, tc.enh, tc.msg)
			}
		})
	}
}

// Reserved prefixes reach the resolver untouched: "ra+abc" is not stripped to
// "ra", and the domain is IDNA encoded and lowercased before the lookup.
func TestRcptNormalizationKeepsFullLocalPart(t *testing.T) {
	fp := newFake()
	addr := startServer(t, fp, nil)
	c := dial(t, addr)
	if err := c.Mail("", nil); err != nil {
		t.Fatalf("mail <>: %v", err)
	}
	_ = c.Rcpt("RA+abc@Alias.Example", nil)
	_ = c.Rcpt("B+short@alias.example", nil)
	if err := c.Rcpt("User@bücher.example", nil); err != nil {
		t.Fatalf("idna rcpt: %v", err)
	}
	got := fp.resolvedCopy()
	want := []string{"ra+abc@alias.example", "b+short@alias.example", "user@xn--bcher-kva.example"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("resolver saw %v, want %v", got, want)
	}
}

func TestDataAcceptedAfterCommit(t *testing.T) {
	fp := newFake()
	fp.delay = 150 * time.Millisecond
	addr := startServer(t, fp, nil)
	c := dial(t, addr)
	if err := c.Mail("jane@store.example", nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"shop.k7q2@alias.example", "news.x1y2@alias.example", "shop.k7q2@alias.example"} {
		if err := c.Rcpt(to, nil); err != nil {
			t.Fatalf("rcpt %s: %v", to, err)
		}
	}
	raw := fixture(t)
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	resp, err := w.CloseWithResponse()
	if err != nil {
		t.Fatalf("data: %v", err)
	}
	gotAt := time.Now()
	if !strings.HasPrefix(resp.StatusText, "2.0.0 Queued as ") || len(resp.StatusText) != len("2.0.0 Queued as ")+26 {
		t.Fatalf("response %q", resp.StatusText)
	}
	h := fp.handledCopy()
	if len(h) != 2 {
		t.Fatalf("Handle called %d times, want 2 (duplicate RCPT collapsed)", len(h))
	}
	fp.mu.Lock()
	committed := fp.committed
	fp.mu.Unlock()
	if !gotAt.After(committed) {
		t.Fatal("250 arrived before the pipeline committed")
	}
	for i, in := range h {
		if in.Source != "smtp" || in.EnvelopeFrom != "jane@store.example" || in.RemoteIP != "127.0.0.1" {
			t.Fatalf("inbound %d: %+v", i, in)
		}
		if !bytes.Equal(in.Raw, raw) {
			t.Fatalf("inbound %d: raw differs (%d vs %d bytes)", i, len(in.Raw), len(raw))
		}
		if in.ReceivedAt.IsZero() {
			t.Fatalf("inbound %d: zero ReceivedAt", i)
		}
		if in.Target == nil || in.Target.Address != in.EnvelopeTo {
			t.Fatalf("inbound %d: RCPT target not carried: %+v", i, in.Target)
		}
	}
	if h[0].EnvelopeTo != "shop.k7q2@alias.example" || h[1].EnvelopeTo != "news.x1y2@alias.example" {
		t.Fatalf("recipients %q %q", h[0].EnvelopeTo, h[1].EnvelopeTo)
	}
}

func TestDataStoreFailureIs451(t *testing.T) {
	fp := newFake()
	fp.handleDec = mail.TempFail451
	fp.handleErr = errors.New("sqlite: disk full")
	addr := startServer(t, fp, nil)
	resp := sendOne(t, addr, "jane@store.example", "shop.k7q2@alias.example", fixture(t))
	se := smtpErr(t, resp)
	if se.Code != 451 || se.EnhancedCode != (gosmtp.EnhancedCode{4, 3, 0}) {
		t.Fatalf("got %d %v %q, want 451 4.3.0", se.Code, se.EnhancedCode, se.Message)
	}
}

func TestDataReplyRejectionPropagates(t *testing.T) {
	fp := newFake()
	fp.handleDec = mail.Reject550
	fp.handleTxt = "5.7.1 Reply not authorized"
	addr := startServer(t, fp, nil)
	err := sendOne(t, addr, "owner@gmail.com", "shop.k7q2@alias.example", fixture(t))
	se := smtpErr(t, err)
	if se.Code != 550 || se.EnhancedCode != (gosmtp.EnhancedCode{5, 7, 1}) || se.Message != "Reply not authorized" {
		t.Fatalf("got %d %v %q", se.Code, se.EnhancedCode, se.Message)
	}
}

// A temporary failure for one recipient wins over acceptance for another so
// the sender retries; the accepted recipient's pipeline still ran.
func TestDataMixedOutcomesPreferTempFail(t *testing.T) {
	fp := &mixedPipeline{fakePipeline: newFake()}
	addr := startServer(t, fp, nil)
	c := dial(t, addr)
	if err := c.Mail("jane@store.example", nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"shop.k7q2@alias.example", "news.x1y2@alias.example"} {
		if err := c.Rcpt(to, nil); err != nil {
			t.Fatal(err)
		}
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(fixture(t))
	_, err = w.CloseWithResponse()
	se := smtpErr(t, err)
	if se.Code != 451 {
		t.Fatalf("got %d, want 451", se.Code)
	}
	if len(fp.handledCopy()) != 2 {
		t.Fatalf("Handle called %d times, want 2", len(fp.handledCopy()))
	}
}

type mixedPipeline struct{ *fakePipeline }

func (m *mixedPipeline) Handle(ctx context.Context, in mail.Inbound) (mail.Decision, string, error) {
	m.fakePipeline.Handle(ctx, in)
	if in.EnvelopeTo == "news.x1y2@alias.example" {
		return mail.TempFail451, "", errors.New("store: busy")
	}
	return mail.Accept, "", nil
}

func TestDataSizeCap552(t *testing.T) {
	fp := newFake()
	addr := startServer(t, fp, func(o *Options) { o.MaxMessageBytes = 4096 })
	big := append(fixture(t), bytes.Repeat([]byte(strings.Repeat("x", 70)+"\r\n"), 120)...)
	err := sendOne(t, addr, "jane@store.example", "shop.k7q2@alias.example", big)
	se := smtpErr(t, err)
	if se.Code != 552 || se.EnhancedCode != (gosmtp.EnhancedCode{5, 3, 4}) {
		t.Fatalf("got %d %v %q, want 552 5.3.4", se.Code, se.EnhancedCode, se.Message)
	}
	if len(fp.handledCopy()) != 0 {
		t.Fatal("pipeline ran for an oversized message")
	}
	// SIZE is advertised with the cap.
	c := dial(t, addr)
	if size, ok := c.MaxMessageSize(); !ok || size != 4096 {
		t.Fatalf("SIZE advertised %d %v, want 4096", size, ok)
	}
}

func TestDataLineTooLong500(t *testing.T) {
	fp := newFake()
	addr := startServer(t, fp, nil)
	raw := append(fixture(t), bytes.Repeat([]byte("y"), 5000)...)
	raw = append(raw, "\r\n"...)
	err := sendOne(t, addr, "jane@store.example", "shop.k7q2@alias.example", raw)
	se := smtpErr(t, err)
	if se.Code != 500 || se.EnhancedCode != (gosmtp.EnhancedCode{5, 6, 0}) {
		t.Fatalf("got %d %v %q, want 500 5.6.0", se.Code, se.EnhancedCode, se.Message)
	}
	if len(fp.handledCopy()) != 0 {
		t.Fatal("pipeline ran for a message with an over long line")
	}
}

func TestDataTooManyHeaderLines550(t *testing.T) {
	fp := newFake()
	addr := startServer(t, fp, nil)
	var b strings.Builder
	b.WriteString("From: a@store.example\r\nTo: shop.k7q2@alias.example\r\nSubject: x\r\n")
	for i := 0; i < 205; i++ {
		fmt.Fprintf(&b, "X-Filler-%d: v\r\n", i)
	}
	b.WriteString("\r\nbody\r\n")
	err := sendOne(t, addr, "a@store.example", "shop.k7q2@alias.example", []byte(b.String()))
	se := smtpErr(t, err)
	if se.Code != 550 || se.EnhancedCode != (gosmtp.EnhancedCode{5, 6, 0}) {
		t.Fatalf("got %d %v %q, want 550 5.6.0", se.Code, se.EnhancedCode, se.Message)
	}
	if len(fp.handledCopy()) != 0 {
		t.Fatal("pipeline ran for a message with too many header lines")
	}
}

func TestExactlyMaxHeaderLinesAccepted(t *testing.T) {
	fp := newFake()
	addr := startServer(t, fp, nil)
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "X-H-%d: v\r\n", i)
	}
	b.WriteString("\r\nbody\r\n")
	if err := sendOne(t, addr, "a@store.example", "shop.k7q2@alias.example", []byte(b.String())); err != nil {
		t.Fatalf("200 header lines refused: %v", err)
	}
}

func TestNoAuthOnPort25(t *testing.T) {
	addr := startServer(t, newFake(), nil)
	c := dial(t, addr)
	if ok, _ := c.Extension("AUTH"); ok {
		t.Fatal("AUTH advertised on the port 25 listener")
	}
	if ok, _ := c.Extension("SMTPUTF8"); !ok {
		t.Fatal("SMTPUTF8 not advertised")
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		t.Fatal("STARTTLS advertised without a TLS config")
	}
	// A raw AUTH command is refused with a 5xx.
	code := rawCommand(t, addr, "AUTH PLAIN AGpvaG4AcGFzcw==")
	if code/100 != 5 {
		t.Fatalf("AUTH PLAIN answered %d, want 5xx", code)
	}
}

func TestMaxRecipients(t *testing.T) {
	addr := startServer(t, newFake(), func(o *Options) { o.MaxRecipients = 2 })
	c := dial(t, addr)
	if err := c.Mail("a@store.example", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("shop.k7q2@alias.example", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("news.x1y2@alias.example", nil); err != nil {
		t.Fatal(err)
	}
	err := c.Rcpt("off.a1b2@alias.example", nil)
	se := smtpErr(t, err)
	if se.Code != 452 {
		t.Fatalf("third recipient answered %d, want 452", se.Code)
	}
}

func TestPerIPConcurrentLimit421(t *testing.T) {
	addr := startServer(t, newFake(), func(o *Options) { o.MaxConnsPerIP = 2; o.ConnsPerMinute = -1 })
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, line := connectGreeting(t, addr)
		conns = append(conns, c)
		if !strings.HasPrefix(line, "220 ") {
			t.Fatalf("conn %d greeting %q", i, line)
		}
	}
	c3, line := connectGreeting(t, addr)
	conns = append(conns, c3)
	if !strings.HasPrefix(line, "421 4.7.0 ") {
		t.Fatalf("third connection greeting %q, want 421", line)
	}
	// Closing one frees a slot.
	_ = conns[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c4, line := connectGreeting(t, addr)
		conns = append(conns, c4)
		if strings.HasPrefix(line, "220 ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not released, greeting %q", line)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPerIPRateLimit421(t *testing.T) {
	addr := startServer(t, newFake(), func(o *Options) { o.MaxConnsPerIP = -1; o.ConnsPerMinute = 3 })
	for i := 0; i < 3; i++ {
		c, line := connectGreeting(t, addr)
		_ = c.Close()
		if !strings.HasPrefix(line, "220 ") {
			t.Fatalf("conn %d greeting %q", i, line)
		}
	}
	c, line := connectGreeting(t, addr)
	_ = c.Close()
	if !strings.HasPrefix(line, "421 ") {
		t.Fatalf("fourth connection in a minute greeted %q, want 421", line)
	}
}

func TestIPLimiterWindowSlides(t *testing.T) {
	l := newIPLimiter(-1, 2, time.Minute)
	now := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return now }
	if !l.acquire("10.0.0.1") || !l.acquire("10.0.0.1") {
		t.Fatal("first two refused")
	}
	if l.acquire("10.0.0.1") {
		t.Fatal("third accepted inside the window")
	}
	if !l.acquire("10.0.0.2") {
		t.Fatal("other IP refused")
	}
	now = now.Add(61 * time.Second)
	if !l.acquire("10.0.0.1") {
		t.Fatal("refused after the window slid")
	}
	l.release("10.0.0.1")
	l.release("10.0.0.1")
	l.release("10.0.0.1")
	l.release("10.0.0.3") // unknown ip is a no-op
}

func TestNewRequiresPipeline(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New accepted empty options")
	}
	if _, err := New(Options{Resolver: newFake()}); err == nil {
		t.Fatal("New accepted a resolver without a handler")
	}
	s, err := New(Options{Pipeline: newFake()})
	if err != nil {
		t.Fatal(err)
	}
	if s.opts.Hostname != "localhost" || s.opts.MaxMessageBytes != mail.MaxMessageBytes || s.opts.MaxRecipients != 10 {
		t.Fatalf("defaults not applied: %+v", s.opts)
	}
	if err := s.ListenAndServe(); err == nil {
		t.Fatal("ListenAndServe with empty Addr succeeded")
	}
}

func TestListenAndServe(t *testing.T) {
	s, err := New(Options{Addr: "127.0.0.1:0", Pipeline: newFake(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe() }()
	deadline := time.Now().Add(2 * time.Second)
	for s.Addr() == nil {
		if time.Now().After(deadline) {
			t.Fatal("server did not bind")
		}
		time.Sleep(5 * time.Millisecond)
	}
	c, line := connectGreeting(t, s.Addr().String())
	_ = c.Close()
	if !strings.HasPrefix(line, "220 localhost ESMTP") {
		t.Fatalf("greeting %q", line)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
}

func TestHeaderLines(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"", 0},
		{"A: 1\r\nB: 2\r\n\r\nbody\r\n", 2},
		{"A: 1\n continued\nB: 2\n\nbody", 3},
		{"A: 1\r\nB: 2", 2},
		{"\r\nbody only", 0},
	}
	for _, tc := range cases {
		if got := headerLines([]byte(tc.raw)); got != tc.want {
			t.Errorf("headerLines(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestSMTPErrorMapping(t *testing.T) {
	e := smtpError(550, gosmtp.EnhancedCode{5, 1, 1}, "5.7.1 Relay not permitted", "No such address")
	if e.EnhancedCode != (gosmtp.EnhancedCode{5, 7, 1}) || e.Message != "Relay not permitted" {
		t.Fatalf("%+v", e)
	}
	e = smtpError(550, gosmtp.EnhancedCode{5, 1, 1}, "", "No such address")
	if e.EnhancedCode != (gosmtp.EnhancedCode{5, 1, 1}) || e.Message != "No such address" {
		t.Fatalf("%+v", e)
	}
	e = smtpError(450, gosmtp.EnhancedCode{4, 7, 1}, "slow down", "Rate limit")
	if e.EnhancedCode != (gosmtp.EnhancedCode{4, 7, 1}) || e.Message != "slow down" {
		t.Fatalf("%+v", e)
	}
	// A class mismatch (5.x.x text on a 4xx reply) keeps the default code.
	e = smtpError(450, gosmtp.EnhancedCode{4, 7, 1}, "5.1.1 nope", "Rate limit")
	if e.EnhancedCode != (gosmtp.EnhancedCode{4, 7, 1}) || e.Message != "5.1.1 nope" {
		t.Fatalf("%+v", e)
	}
	for _, bad := range []string{"5.1", "a.b.c", "5.1.1.1", "9.1.1", "5..1"} {
		if _, _, ok := splitEnhanced(bad); ok {
			t.Errorf("splitEnhanced(%q) accepted", bad)
		}
	}
}

func TestNormalizeAddress(t *testing.T) {
	good := map[string]string{
		"Shop.K7Q2@Alias.Example": "shop.k7q2@alias.example",
		"user@bücher.example":     "user@xn--bcher-kva.example",
		" a@b.c ":                 "a@b.c",
	}
	for in, want := range good {
		got, err := normalizeAddress(in)
		if err != nil || got != want {
			t.Errorf("normalizeAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "nope", "@x.y", "a@", "a b@x.y", "a@x y"} {
		if _, err := normalizeAddress(bad); err == nil {
			t.Errorf("normalizeAddress(%q) accepted", bad)
		}
	}
}

// sendOne runs a full transaction and returns the DATA error (nil on 250).
func sendOne(t *testing.T, addr, from, to string, raw []byte) error {
	t.Helper()
	c := dial(t, addr)
	if err := c.Mail(from, nil); err != nil {
		t.Fatalf("mail: %v", err)
	}
	if err := c.Rcpt(to, nil); err != nil {
		t.Fatalf("rcpt: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("data: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		// The server may answer before the whole body is written on a cap hit.
		_ = err
	}
	_, err = w.CloseWithResponse()
	return err
}

// connectGreeting opens a raw TCP connection and returns the first line.
func connectGreeting(t *testing.T, addr string) (net.Conn, string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("greeting: %v", err)
	}
	return c, strings.TrimRight(line, "\r\n")
}

// rawCommand sends EHLO then one command and returns its reply code.
func rawCommand(t *testing.T, addr, cmd string) int {
	t.Helper()
	c, _ := connectGreeting(t, addr)
	defer c.Close()
	r := bufio.NewReader(c)
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "EHLO client.test\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("ehlo: %v", err)
		}
		if len(line) >= 4 && line[3] == ' ' {
			break
		}
	}
	fmt.Fprintf(c, "%s\r\n", cmd)
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("command: %v", err)
	}
	var code int
	fmt.Sscanf(line, "%d", &code)
	return code
}
