package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	cfbackend "github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/ids"
	cfingress "github.com/SwathiMystery/veil/internal/mail/ingress/cloudflare"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

func TestWorkerSecretLookup(t *testing.T) {
	v, st := fbUnlockedVault(t)
	ctx := context.Background()
	lookup := WorkerSecretLookup(st, v)

	if _, err := lookup.WorkerSecret(ctx, "unknown.example"); !errors.Is(err, cfingress.ErrUnknownDomain) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := lookup.WorkerSecret(ctx, ""); !errors.Is(err, cfingress.ErrUnknownDomain) {
		t.Fatalf("empty: %v", err)
	}
	// A native domain is not a worker domain.
	nat := &model.Domain{ID: ids.New(), Name: "native.example", Backend: model.BackendNativeSMTP}
	if err := store.InsertDomain(ctx, st.DB, nat); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup.WorkerSecret(ctx, "native.example"); !errors.Is(err, cfingress.ErrUnknownDomain) {
		t.Fatalf("native: %v", err)
	}
	// A worker domain without a secret yet.
	wd := &model.Domain{ID: ids.New(), Name: "worker.example", Backend: model.BackendCloudflareWorker, CFZoneID: "z1"}
	if err := store.InsertDomain(ctx, st.DB, wd); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup.WorkerSecret(ctx, "worker.example"); !errors.Is(err, cfingress.ErrUnknownDomain) {
		t.Fatalf("no secret: %v", err)
	}
	raw, shown, err := cfbackend.NewWorkerSecret()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := v.EncS("domain", wd.ID, "worker_secret_senc", raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDomainWorkerSecret(ctx, st.DB, wd.ID, blob); err != nil {
		t.Fatal(err)
	}
	key, err := lookup.WorkerSecret(ctx, "Worker.Example.")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, cfbackend.WorkerHMACKey(raw)) || string(key) != shown {
		t.Fatalf("key %q is not the base64 text the worker holds (%q)", key, shown)
	}
	// reply_domain is matched as well, since reverse aliases live there.
	rd := &model.Domain{ID: ids.New(), Name: "worker2.example", ReplyDomain: "reply.example", Backend: model.BackendCloudflareWorker, CFZoneID: "z2"}
	if err := store.InsertDomain(ctx, st.DB, rd); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup.WorkerSecret(ctx, "reply.example"); !errors.Is(err, cfingress.ErrUnknownDomain) {
		t.Fatalf("reply domain without secret: %v", err)
	}
	raw2, _, _ := cfbackend.NewWorkerSecret()
	blob2, _ := v.EncS("domain", rd.ID, "worker_secret_senc", raw2)
	if err := store.SetDomainWorkerSecret(ctx, st.DB, rd.ID, blob2); err != nil {
		t.Fatal(err)
	}
	key2, err := lookup.WorkerSecret(ctx, "Reply.Example")
	if err != nil {
		t.Fatalf("reply domain: %v", err)
	}
	if !bytes.Equal(key2, cfbackend.WorkerHMACKey(raw2)) {
		t.Fatal("reply domain resolved to the wrong key")
	}
	// A native domain owning the same reply_domain does not shadow it.
	nat2 := &model.Domain{ID: ids.New(), Name: "native2.example", ReplyDomain: "reply.example", Backend: model.BackendNativeSMTP}
	if err := store.InsertDomain(ctx, st.DB, nat2); err != nil {
		t.Fatal(err)
	}
	if k, err := lookup.WorkerSecret(ctx, "reply.example"); err != nil || !bytes.Equal(k, key2) {
		t.Fatalf("worker domain not preferred: %v", err)
	}
}

func TestCloudflareIngressRoute(t *testing.T) {
	v, st := fbUnlockedVault(t)
	ctx := context.Background()
	wd := &model.Domain{ID: ids.New(), Name: "worker.example", Backend: model.BackendCloudflareWorker, CFZoneID: "z1"}
	if err := store.InsertDomain(ctx, st.DB, wd); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := cfbackend.NewWorkerSecret()
	blob, _ := v.EncS("domain", wd.ID, "worker_secret_senc", raw)
	if err := store.SetDomainWorkerSecret(ctx, st.DB, wd.ID, blob); err != nil {
		t.Fatal(err)
	}
	key := cfbackend.WorkerHMACKey(raw)
	m := &fbMail{}
	h := New(config.Defaults(), Deps{Store: st, Vault: v, Mail: m})

	body := []byte("From: Jane <jane@store.example>\r\nTo: <shop@worker.example>\r\nSubject: hi\r\n\r\nhello\r\n")
	post := func(to, sigKey string, tsDelta time.Duration) *httptest.ResponseRecorder {
		ts := strconv.FormatInt(time.Now().Add(tsDelta).Unix(), 10)
		from := "jane@store.example"
		r := httptest.NewRequest("POST", "/ingress/cloudflare", bytes.NewReader(body))
		r.Header.Set("Content-Type", "message/rfc822")
		r.Header.Set(cfingress.HeaderTS, ts)
		r.Header.Set(cfingress.HeaderFrom, from)
		r.Header.Set(cfingress.HeaderTo, to)
		r.Header.Set(cfingress.HeaderSig, cfingress.SignHex([]byte(sigKey), ts, from, to, body))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr
	}
	if rr := post("shop@worker.example", string(key), 0); rr.Code != 200 {
		t.Fatalf("accepted: %d %s", rr.Code, rr.Body.String())
	}
	if m.handled != 1 {
		t.Fatalf("pipeline handled %d", m.handled)
	}
	// The same bytes again are a duplicate (200, not handled twice).
	if rr := post("shop@worker.example", string(key), 0); rr.Code != 200 || m.handled != 1 {
		t.Fatalf("duplicate: %d handled %d", rr.Code, m.handled)
	}
	// Dedupe persisted in the store table.
	var n int
	sum := sha256.Sum256(body)
	if err := st.DB.QueryRowContext(ctx, `SELECT count(*) FROM ingress_dedupe WHERE hash = ?`, sum[:]).Scan(&n); err != nil || n != 1 {
		t.Fatalf("dedupe row %d %v (%s)", n, err, hex.EncodeToString(sum[:4]))
	}
	body = append(body, []byte("more\r\n")...)
	if rr := post("nobody@worker.example", string(key), 0); rr.Code != 550 {
		t.Fatalf("unknown recipient: %d", rr.Code)
	}
	if rr := post("shop@worker.example", "wrong", 0); rr.Code != 401 {
		t.Fatalf("bad signature: %d", rr.Code)
	}
	if rr := post("shop@worker.example", string(key), -time.Hour); rr.Code != 401 {
		t.Fatalf("stale: %d", rr.Code)
	}
	if rr := post("shop@native.example", string(key), 0); rr.Code != 401 {
		t.Fatalf("unknown domain: %d", rr.Code)
	}
	// A worker domain whose reply_domain differs from its name: replies to
	// reverse aliases arrive at ra+<token>@<reply_domain> and must resolve
	// to the same secret (finding: lookup ignored reply_domain).
	rd := &model.Domain{ID: ids.New(), Name: "worker2.example", ReplyDomain: "reply.example", Backend: model.BackendCloudflareWorker, CFZoneID: "z2"}
	if err := store.InsertDomain(ctx, st.DB, rd); err != nil {
		t.Fatal(err)
	}
	raw2, _, _ := cfbackend.NewWorkerSecret()
	blob2, _ := v.EncS("domain", rd.ID, "worker_secret_senc", raw2)
	if err := store.SetDomainWorkerSecret(ctx, st.DB, rd.ID, blob2); err != nil {
		t.Fatal(err)
	}
	key2 := cfbackend.WorkerHMACKey(raw2)
	body = append(body, []byte("reply\r\n")...)
	handled := m.handled
	if rr := post("ra+abcdefghijklmnopqrst@reply.example", string(key2), 0); rr.Code != 200 {
		t.Fatalf("reverse alias on reply_domain: %d %s", rr.Code, rr.Body.String())
	}
	if m.handled != handled+1 {
		t.Fatalf("reverse alias not handled: %d", m.handled)
	}
	// The first domain's key does not sign for the second domain.
	body = append(body, []byte("again\r\n")...)
	if rr := post("ra+abcdefghijklmnopqrst@reply.example", string(key), 0); rr.Code != 401 {
		t.Fatalf("wrong key for reply_domain: %d", rr.Code)
	}
	// Cookies and CSRF are irrelevant on this route: no auth header needed,
	// GET is a plain 405 from the mux.
	r := httptest.NewRequest("GET", "/ingress/cloudflare", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != 405 {
		t.Fatalf("GET: %d", rr.Code)
	}
}
