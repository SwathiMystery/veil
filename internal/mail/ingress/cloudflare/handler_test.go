package cloudflare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/store"
)

const (
	testSecret = "test-secret"
	testTS     = int64(1798362900) // 2026-12-24T09:15:00Z
	aliasTo    = "shop.k7q2@alias.example"
	aliasFrom  = "jane@store.example"
)

type fakePipeline struct {
	mu   sync.Mutex
	rcpt map[string]struct {
		dec  mail.Decision
		text string
	}
	handled   []mail.Inbound
	handleDec mail.Decision
	handleErr error
}

func newFake() *fakePipeline {
	f := &fakePipeline{rcpt: map[string]struct {
		dec  mail.Decision
		text string
	}{}}
	f.rcpt[aliasTo] = struct {
		dec  mail.Decision
		text string
	}{mail.Accept, ""}
	f.rcpt["gone.c3d4@alias.example"] = struct {
		dec  mail.Decision
		text string
	}{mail.Reject550, "5.1.1 No such address"}
	f.rcpt["busy.e5f6@alias.example"] = struct {
		dec  mail.Decision
		text string
	}{mail.TempFail451, "4.7.1 Rate limit, try later"}
	return f
}

func (f *fakePipeline) ResolveRecipient(_ context.Context, address string) (mail.Target, mail.Decision, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.rcpt[address]; ok {
		return mail.Target{Address: address}, r.dec, r.text
	}
	return mail.Target{}, mail.Reject550, "5.1.1 No such address"
}

func (f *fakePipeline) Handle(_ context.Context, in mail.Inbound) (mail.Decision, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handled = append(f.handled, in)
	return f.handleDec, "", f.handleErr
}

func (f *fakePipeline) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.handled)
}

func secrets() SecretLookup {
	return SecretFunc(func(_ context.Context, domain string) ([]byte, error) {
		switch domain {
		case "alias.example":
			return []byte(testSecret), nil
		case "nosecret.example":
			return nil, nil
		case "broken.example":
			return nil, errors.New("db closed")
		}
		return nil, ErrUnknownDomain
	})
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newHandler(t *testing.T, fp *fakePipeline, tune func(*Options)) (*Handler, *clock) {
	t.Helper()
	ck := &clock{t: time.Unix(testTS, 0)}
	opts := Options{
		Secrets:  secrets(),
		Pipeline: fp,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:      ck.now,
	}
	if tune != nil {
		tune(&opts)
	}
	h, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h, ck
}

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "testdata", "ingress", "simple.eml"))
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return b
}

// post builds a signed worker request. tune may alter headers after signing.
func post(t *testing.T, h http.Handler, secret, ts, from, to string, body []byte, tune func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/ingress/cloudflare", bytes.NewReader(body))
	req.RemoteAddr = "198.51.100.7:4433"
	req.Header.Set("Content-Type", "message/rfc822")
	req.Header.Set(HeaderTS, ts)
	req.Header.Set(HeaderFrom, from)
	req.Header.Set(HeaderTo, to)
	req.Header.Set(HeaderSig, SignHex([]byte(secret), ts, from, to, body))
	if tune != nil {
		tune(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func tsStr(ts int64) string { return strconv.FormatInt(ts, 10) }

func TestAccepted(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	raw := fixture(t)
	rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	if fp.count() != 1 {
		t.Fatalf("Handle called %d times", fp.count())
	}
	in := fp.handled[0]
	if in.Source != "cloudflare" || in.EnvelopeFrom != aliasFrom || in.EnvelopeTo != aliasTo || in.RemoteIP != "198.51.100.7" {
		t.Fatalf("inbound %+v", in)
	}
	if in.Target == nil || in.Target.Address != aliasTo {
		t.Fatalf("RCPT target not carried: %+v", in.Target)
	}
	if !bytes.Equal(in.Raw, raw) || in.ReceivedAt.Unix() != testTS {
		t.Fatalf("raw or time wrong: %d bytes at %v", len(in.Raw), in.ReceivedAt)
	}
}

// The signature covers the header values as sent; the pipeline receives the
// normalized address. A bounce has an empty envelope from.
func TestNormalizationAndBounce(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	rec := post(t, h, testSecret, tsStr(testTS), "<>", "<Shop.K7Q2@Alias.Example>", fixture(t), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	in := fp.handled[0]
	if in.EnvelopeFrom != "" || in.EnvelopeTo != aliasTo {
		t.Fatalf("inbound %+v", in)
	}
}

func TestSignatureMismatch(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	raw := fixture(t)
	cases := map[string]func(*http.Request){
		"wrong secret": func(r *http.Request) {
			r.Header.Set(HeaderSig, SignHex([]byte("other"), tsStr(testTS), aliasFrom, aliasTo, raw))
		},
		"tampered to":   func(r *http.Request) { r.Header.Set(HeaderTo, "news.x1y2@alias.example") },
		"tampered from": func(r *http.Request) { r.Header.Set(HeaderFrom, "mallory@evil.example") },
		"tampered ts":   func(r *http.Request) { r.Header.Set(HeaderTS, tsStr(testTS+1)) },
		"tampered body": func(r *http.Request) {
			r.Body = io.NopCloser(bytes.NewReader(append(append([]byte(nil), raw...), 'x')))
		},
	}
	for name, tune := range cases {
		t.Run(name, func(t *testing.T) {
			rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, tune)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
			}
		})
	}
	if fp.count() != 0 {
		t.Fatalf("pipeline ran %d times on bad signatures", fp.count())
	}
}

func TestTimestampWindow(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	raw := fixture(t)
	for _, tc := range []struct {
		skew int64
		want int
	}{{0, 200}, {300, 200}, {-300, 200}, {301, 401}, {-301, 401}, {3600, 401}} {
		// Distinct bodies so dedupe does not interfere.
		body := append([]byte("X-Case: "+strconv.FormatInt(tc.skew, 10)+"\r\n"), raw...)
		rec := post(t, h, testSecret, tsStr(testTS+tc.skew), aliasFrom, aliasTo, body, nil)
		if rec.Code != tc.want {
			t.Errorf("skew %d: status %d, want %d (%s)", tc.skew, rec.Code, tc.want, strings.TrimSpace(rec.Body.String()))
		}
	}
}

func TestDedupe24h(t *testing.T) {
	fp := newFake()
	h, ck := newHandler(t, fp, nil)
	raw := fixture(t)
	first := post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, nil)
	if first.Code != 200 {
		t.Fatalf("first %d", first.Code)
	}
	// A retry minutes later with a fresh timestamp and the same bytes is a duplicate.
	ck.advance(2 * time.Minute)
	again := post(t, h, testSecret, tsStr(testTS+120), aliasFrom, aliasTo, raw, nil)
	if again.Code != 200 || !strings.Contains(again.Body.String(), "duplicate") {
		t.Fatalf("retry %d %q", again.Code, again.Body.String())
	}
	if fp.count() != 1 {
		t.Fatalf("Handle called %d times, want 1", fp.count())
	}
	// After the 24 h window the same bytes are processed again.
	ck.advance(24 * time.Hour)
	later := post(t, h, testSecret, tsStr(ck.now().Unix()), aliasFrom, aliasTo, raw, nil)
	if later.Code != 200 || strings.Contains(later.Body.String(), "duplicate") {
		t.Fatalf("after ttl %d %q", later.Code, later.Body.String())
	}
	if fp.count() != 2 {
		t.Fatalf("Handle called %d times, want 2", fp.count())
	}
}

func TestUnknownRecipient550(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	raw := fixture(t)
	rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, "gone.c3d4@alias.example", raw, nil)
	if rec.Code != 550 || !strings.Contains(rec.Body.String(), "No such address") {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	rec = post(t, h, testSecret, tsStr(testTS), aliasFrom, "nobody@alias.example", raw, nil)
	if rec.Code != 550 {
		t.Fatalf("status %d", rec.Code)
	}
	if fp.count() != 0 {
		t.Fatal("Handle ran for a rejected recipient")
	}
	// A rejection does not poison the dedupe table: once the alias exists the
	// same bytes are processed.
	fp.mu.Lock()
	fp.rcpt["nobody@alias.example"] = struct {
		dec  mail.Decision
		text string
	}{mail.Accept, ""}
	fp.mu.Unlock()
	rec = post(t, h, testSecret, tsStr(testTS), aliasFrom, "nobody@alias.example", raw, nil)
	if rec.Code != 200 || fp.count() != 1 {
		t.Fatalf("after alias created: %d, handled %d", rec.Code, fp.count())
	}
}

func TestPerAliasLimit429(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, "busy.e5f6@alias.example", fixture(t), nil)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("status %d retry-after %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if fp.count() != 0 {
		t.Fatal("Handle ran for a rate limited recipient")
	}
}

func TestStorageFailure500(t *testing.T) {
	fp := newFake()
	fp.handleDec = mail.TempFail451
	fp.handleErr = errors.New("sqlite: disk I/O error")
	h, _ := newHandler(t, fp, nil)
	raw := fixture(t)
	rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", rec.Code)
	}
	// The failed message is not remembered as seen, so the worker's retry is processed.
	fp.mu.Lock()
	fp.handleDec, fp.handleErr = mail.Accept, nil
	fp.mu.Unlock()
	rec = post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, nil)
	if rec.Code != 200 || fp.count() != 2 {
		t.Fatalf("retry %d handled %d", rec.Code, fp.count())
	}
}

func TestReplyRejectedAtHandleIs550(t *testing.T) {
	fp := newFake()
	fp.handleDec = mail.Reject550
	h, _ := newHandler(t, fp, nil)
	rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, fixture(t), nil)
	if rec.Code != 550 {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestDomainProblems(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	raw := fixture(t)
	for _, tc := range []struct {
		to   string
		want int
	}{
		{"x@unknown.example", http.StatusUnauthorized},
		{"x@nosecret.example", http.StatusUnauthorized},
		{"x@broken.example", http.StatusInternalServerError},
	} {
		rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, tc.to, raw, nil)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.to, rec.Code, tc.want)
		}
	}
	if fp.count() != 0 {
		t.Fatal("pipeline ran")
	}
}

func TestMalformedRequests(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, func(o *Options) { o.MaxBytes = 2048 })
	raw := fixture(t)
	cases := []struct {
		name string
		tune func(*http.Request)
		want int
	}{
		{"missing sig", func(r *http.Request) { r.Header.Del(HeaderSig) }, 400},
		{"missing to", func(r *http.Request) { r.Header.Del(HeaderTo) }, 400},
		{"missing ts", func(r *http.Request) { r.Header.Del(HeaderTS) }, 400},
		{"bad ts", func(r *http.Request) { r.Header.Set(HeaderTS, "yesterday") }, 400},
		{"negative ts", func(r *http.Request) { r.Header.Set(HeaderTS, "-5") }, 400},
		{"short sig", func(r *http.Request) { r.Header.Set(HeaderSig, "abcd") }, 400},
		{"non hex sig", func(r *http.Request) { r.Header.Set(HeaderSig, strings.Repeat("zz", 32)) }, 400},
		{"bad to", func(r *http.Request) { r.Header.Set(HeaderTo, "not-an-address") }, 400},
		{"bad from", func(r *http.Request) { r.Header.Set(HeaderFrom, "nope") }, 400},
		{"empty body", func(r *http.Request) { r.Body = io.NopCloser(bytes.NewReader(nil)) }, 400},
		{"too large", func(r *http.Request) {
			r.Body = io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), 4096)))
		}, 413},
		{"get", func(r *http.Request) { r.Method = http.MethodGet }, 405},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, tc.tune)
			if rec.Code != tc.want {
				t.Fatalf("status %d body %q, want %d", rec.Code, rec.Body.String(), tc.want)
			}
		})
	}
	if fp.count() != 0 {
		t.Fatal("pipeline ran on a malformed request")
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New accepted no secrets")
	}
	if _, err := New(Options{Secrets: secrets()}); err == nil {
		t.Fatal("New accepted no pipeline")
	}
	h, err := New(Options{Secrets: secrets(), Pipeline: newFake()})
	if err != nil {
		t.Fatal(err)
	}
	if h.opts.Window != DefaultWindow || h.opts.DedupeTTL != DefaultDedupeTTL || h.opts.MaxBytes != DefaultMaxBytes || h.opts.Dedupe == nil {
		t.Fatalf("defaults not applied: %+v", h.opts)
	}
}

// The worker_request.json fixture is what deploy/cloudflare/worker.js sends for
// simple.eml with the test secret; this keeps the JS and Go signing in step.
func TestWorkerFixture(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "testdata", "ingress", "worker_request.json"))
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	var fx struct {
		Secret  string            `json:"secret"`
		Body    string            `json:"body_file"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	raw := fixture(t)
	hs := fx.Headers
	want := SignHex([]byte(fx.Secret), hs["x-veil-ts"], hs["x-veil-from"], hs["x-veil-to"], raw)
	if hs["x-veil-sig"] != want {
		t.Fatalf("fixture signature %s, recomputed %s", hs["x-veil-sig"], want)
	}
	ts, _ := strconv.ParseInt(hs["x-veil-ts"], 10, 64)
	fp := newFake()
	h, _ := newHandler(t, fp, func(o *Options) { o.Now = func() time.Time { return time.Unix(ts+5, 0) } })
	req := httptest.NewRequest(http.MethodPost, "/ingress/cloudflare", bytes.NewReader(raw))
	for k, v := range hs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || fp.count() != 1 {
		t.Fatalf("fixture request: %d %q", rec.Code, rec.Body.String())
	}
}

func TestSigningString(t *testing.T) {
	bh := sha256.Sum256([]byte("body"))
	got := SigningString("1", "a@b.c", "d@e.f", bh)
	if !strings.HasPrefix(got, "1\na@b.c\nd@e.f\n") || len(got) != len("1\na@b.c\nd@e.f\n")+64 {
		t.Fatalf("%q", got)
	}
}

func TestNormalizeAddressExported(t *testing.T) {
	for in, want := range map[string]string{
		"<Shop@Alias.Example>": "shop@alias.example",
		"user@bücher.example":  "user@xn--bcher-kva.example",
	} {
		got, err := NormalizeAddress(in)
		if err != nil || got != want {
			t.Errorf("NormalizeAddress(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "<>", "x", "@a.b", "a@-b-.c"} {
		if _, err := NormalizeAddress(bad); err == nil {
			t.Errorf("NormalizeAddress(%q) accepted", bad)
		}
	}
}

func TestMemoryDedupe(t *testing.T) {
	m := NewMemoryDedupe()
	ctx := context.Background()
	h := sha256.Sum256([]byte("one"))
	now := time.Unix(testTS, 0)
	if dup, _ := m.Seen(ctx, h[:], now, time.Hour); dup {
		t.Fatal("fresh hash reported seen")
	}
	if dup, _ := m.Seen(ctx, h[:], now.Add(59*time.Minute), time.Hour); !dup {
		t.Fatal("hash inside ttl not seen")
	}
	if dup, _ := m.Seen(ctx, h[:], now.Add(61*time.Minute), time.Hour); dup {
		t.Fatal("expired hash reported seen")
	}
	if err := m.Forget(ctx, h[:]); err != nil || m.Len() != 0 {
		t.Fatalf("forget: %v len %d", err, m.Len())
	}
	if _, err := m.Seen(ctx, []byte("short"), now, time.Hour); err == nil {
		t.Fatal("short hash accepted")
	}
	// Sweep on growth: 5000 expired entries plus one fresh leave one.
	for i := 0; i < 5000; i++ {
		k := sha256.Sum256([]byte(strconv.Itoa(i)))
		_, _ = m.Seen(ctx, k[:], now, time.Minute)
	}
	k := sha256.Sum256([]byte("fresh"))
	_, _ = m.Seen(ctx, k[:], now.Add(2*time.Minute), time.Minute)
	if m.Len() != 1 {
		t.Fatalf("after sweep len %d, want 1", m.Len())
	}
}

func TestStoreDedupe(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenDir(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	d := NewStoreDedupe(st)
	h := sha256.Sum256([]byte("one"))
	now := time.Unix(testTS, 0)
	dup, err := d.Seen(ctx, h[:], now, 24*time.Hour)
	if err != nil || dup {
		t.Fatalf("first: %v %v", dup, err)
	}
	dup, err = d.Seen(ctx, h[:], now.Add(23*time.Hour), 24*time.Hour)
	if err != nil || !dup {
		t.Fatalf("within ttl: %v %v", dup, err)
	}
	dup, err = d.Seen(ctx, h[:], now.Add(25*time.Hour), 24*time.Hour)
	if err != nil || dup {
		t.Fatalf("after ttl: %v %v", dup, err)
	}
	// Refreshed at +25h, so it is seen again at +26h.
	dup, _ = d.Seen(ctx, h[:], now.Add(26*time.Hour), 24*time.Hour)
	if !dup {
		t.Fatal("refreshed entry not seen")
	}
	if err := d.Forget(ctx, h[:]); err != nil {
		t.Fatal(err)
	}
	dup, _ = d.Seen(ctx, h[:], now.Add(26*time.Hour), 24*time.Hour)
	if dup {
		t.Fatal("forgotten hash still seen")
	}
	h2 := sha256.Sum256([]byte("two"))
	_, _ = d.Seen(ctx, h2[:], now, 24*time.Hour)
	n, err := d.Sweep(ctx, now.Add(25*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	var left int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM ingress_dedupe`).Scan(&left); err != nil || left != 1 {
		t.Fatalf("rows left %d %v", left, err)
	}
	if _, err := d.Seen(ctx, []byte("short"), now, time.Hour); err == nil {
		t.Fatal("short hash accepted")
	}
	// The handler works over the persistent table too.
	fp := newFake()
	hd, _ := newHandler(t, fp, func(o *Options) { o.Dedupe = d })
	raw := fixture(t)
	if rec := post(t, hd, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, nil); rec.Code != 200 {
		t.Fatalf("first %d", rec.Code)
	}
	rec := post(t, hd, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "duplicate") || fp.count() != 1 {
		t.Fatalf("second %d %q handled %d", rec.Code, rec.Body.String(), fp.count())
	}
}

func TestConcurrentSameBodyStoredOnce(t *testing.T) {
	fp := newFake()
	h, _ := newHandler(t, fp, nil)
	raw := fixture(t)
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = post(t, h, testSecret, tsStr(testTS), aliasFrom, aliasTo, raw, nil).Code
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	if fp.count() != 1 {
		t.Fatalf("Handle called %d times, want 1", fp.count())
	}
}

// FuzzHeaders feeds arbitrary header values through parse; it must never
// panic and must never reach the pipeline without a valid signature.
func FuzzHeaders(f *testing.F) {
	f.Add(tsStr(testTS), aliasFrom, aliasTo, strings.Repeat("00", 32), "body")
	f.Add("", "", "", "", "")
	f.Add("-1", "<>", "<a@b>", "zz", "x")
	f.Add("99999999999999999999", "a@b.c", "a@b.c", strings.Repeat("ff", 32), "")
	f.Fuzz(func(t *testing.T, ts, from, to, sig, body string) {
		fp := newFake()
		h, err := New(Options{Secrets: secrets(), Pipeline: fp, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Now: func() time.Time { return time.Unix(testTS, 0) }})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/ingress/cloudflare", strings.NewReader(body))
		req.Header.Set(HeaderTS, ts)
		req.Header.Set(HeaderFrom, from)
		req.Header.Set(HeaderTo, to)
		req.Header.Set(HeaderSig, sig)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if fp.count() != 0 {
			t.Fatalf("pipeline reached with headers %q %q %q %q", ts, from, to, sig)
		}
		if rec.Code != 400 && rec.Code != 401 && rec.Code != 500 && rec.Code != 550 {
			t.Fatalf("unexpected status %d", rec.Code)
		}
	})
}
