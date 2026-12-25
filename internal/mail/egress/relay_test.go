package egress

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/SwathiMystery/veil/internal/model"
)

const testRaw = "From: a@alias.test\r\nTo: b@inbox.test\r\nSubject: hi\r\n\r\nbody\r\n"

func TestRelayStartTLSPlain(t *testing.T) {
	rs := startServer(t, false, []string{sasl.Plain, sasl.Login})
	r := rs.relay(t, false, "relayuser", "s3cret")
	perm, err := r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"b@inbox.test", "c@inbox.test"}}, []byte(testRaw))
	if err != nil || perm {
		t.Fatalf("Send: perm=%v err=%v", perm, err)
	}
	msgs := rs.messages()
	if len(msgs) != 1 {
		t.Fatalf("recorded %d messages", len(msgs))
	}
	if msgs[0].From != "b+x@alias.test" || len(msgs[0].To) != 2 || msgs[0].To[1] != "c@inbox.test" {
		t.Fatalf("envelope = %+v", msgs[0])
	}
	if !strings.Contains(string(msgs[0].Data), "Subject: hi") {
		t.Fatalf("data = %q", msgs[0].Data)
	}
	auths := rs.authLog()
	if len(auths) != 1 || auths[0] != "PLAIN relayuser s3cret" {
		t.Fatalf("auth log = %v", auths)
	}
}

func TestRelayImplicitTLSLoginFallback(t *testing.T) {
	rs := startServer(t, true, []string{sasl.Login})
	r := rs.relay(t, true, "relayuser", "s3cret")
	perm, err := r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"b@inbox.test"}}, []byte(testRaw))
	if err != nil || perm {
		t.Fatalf("Send: perm=%v err=%v", perm, err)
	}
	auths := rs.authLog()
	if len(auths) != 1 || auths[0] != "LOGIN relayuser s3cret" {
		t.Fatalf("auth log = %v", auths)
	}
	if len(rs.messages()) != 1 {
		t.Fatal("message not recorded")
	}
}

func TestRelayNoAuthConfigured(t *testing.T) {
	rs := startServer(t, false, nil)
	r := rs.relay(t, false, "", "")
	if perm, err := r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"b@inbox.test"}}, []byte(testRaw)); err != nil || perm {
		t.Fatalf("Send: perm=%v err=%v", perm, err)
	}
	if len(rs.authLog()) != 0 {
		t.Fatal("unexpected AUTH")
	}
	if err := r.Test(context.Background()); err != nil {
		t.Fatalf("Test: %v", err)
	}
}

func TestRelayAuthFailureIsTemporary(t *testing.T) {
	rs := startServer(t, false, []string{sasl.Plain})
	r := rs.relay(t, false, "relayuser", "wrong")
	perm, err := r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"b@inbox.test"}}, []byte(testRaw))
	if err == nil {
		t.Fatal("expected auth failure")
	}
	if perm {
		t.Fatalf("auth failure must be temporary: %v", err)
	}
	if !strings.Contains(err.Error(), "AUTH") {
		t.Fatalf("err = %v", err)
	}
	if err := r.Test(context.Background()); err == nil {
		t.Fatal("Test must fail with bad credentials")
	}
}

func TestRelayCredentialsButNoAuthOffered(t *testing.T) {
	rs := startServer(t, false, nil)
	r := rs.relay(t, false, "relayuser", "s3cret")
	perm, err := r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"b@inbox.test"}}, []byte(testRaw))
	if !errors.Is(err, ErrAuthNotSupported) || perm {
		t.Fatalf("perm=%v err=%v", perm, err)
	}
}

func TestRelayClassification(t *testing.T) {
	rs := startServer(t, false, []string{sasl.Plain})
	rs.mu.Lock()
	rs.rejectRcpt["bad@inbox.test"] = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "No such user"}
	rs.rejectRcpt["busy@inbox.test"] = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 1}, Message: "Try later"}
	rs.mu.Unlock()
	r := rs.relay(t, false, "relayuser", "s3cret")

	perm, err := r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"bad@inbox.test"}}, []byte(testRaw))
	if err == nil || !perm {
		t.Fatalf("550 must be permanent: perm=%v err=%v", perm, err)
	}
	if SMTPCode(err) != 550 {
		t.Fatalf("code = %d", SMTPCode(err))
	}
	perm, err = r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"busy@inbox.test"}}, []byte(testRaw))
	if err == nil || perm {
		t.Fatalf("451 must be temporary: perm=%v err=%v", perm, err)
	}

	rs.mu.Lock()
	rs.rejectData = &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Too big"}
	rs.mu.Unlock()
	perm, err = r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"ok@inbox.test"}}, []byte(testRaw))
	if err == nil || !perm {
		t.Fatalf("552 at DATA must be permanent: perm=%v err=%v", perm, err)
	}
	if Classify(errors.New("plain")) {
		t.Fatal("non SMTP errors are temporary")
	}
}

func TestRelayConnectionRefusedIsTemporary(t *testing.T) {
	rs := startServer(t, false, nil)
	host, port := rs.hostPort(t)
	_ = rs.srv.Close()
	r, err := NewRelay(RelayConfig{Host: host, Port: port, TLS: RelayStartTLS, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	perm, err := r.Send(context.Background(), Envelope{From: "b+x@alias.test", To: []string{"b@inbox.test"}}, []byte(testRaw))
	if err == nil || perm {
		t.Fatalf("perm=%v err=%v", perm, err)
	}
}

func TestRelayContextCancel(t *testing.T) {
	rs := startServer(t, false, nil)
	r := rs.relay(t, false, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	perm, err := r.Send(ctx, Envelope{From: "b+x@alias.test", To: []string{"b@inbox.test"}}, []byte(testRaw))
	if err == nil || perm {
		t.Fatalf("cancelled context must fail temporarily: perm=%v err=%v", perm, err)
	}
}

func TestRelayConfigValidate(t *testing.T) {
	cases := []RelayConfig{
		{Port: 587, TLS: RelayStartTLS},
		{Host: "h", Port: 0, TLS: RelayStartTLS},
		{Host: "h", Port: 587, TLS: "plain"},
	}
	for i, c := range cases {
		if err := c.Validate(); !errors.Is(err, ErrNoEgress) {
			t.Fatalf("case %d: err = %v", i, err)
		}
	}
	if err := (RelayConfig{Host: "h", Port: 465, TLS: RelayImplicit}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRelayConfig(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := LoadRelayConfig(ctx, f.st.DB, f.cr, "veil.test"); !errors.Is(err, ErrNoEgress) {
		t.Fatalf("unset mode: %v", err)
	}
	set := func(k, v string) {
		mustExec(t, f.st, `INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v)
	}
	set(model.SettingEgressMode, ModeDirect)
	if _, err := LoadRelayConfig(ctx, f.st.DB, f.cr, "veil.test"); !errors.Is(err, ErrNoEgress) {
		t.Fatalf("direct mode must report not available: %v", err)
	}
	set(model.SettingEgressMode, ModeRelay)
	if _, err := LoadRelayConfig(ctx, f.st.DB, f.cr, "veil.test"); !errors.Is(err, ErrNoEgress) {
		t.Fatalf("missing host: %v", err)
	}
	set(model.SettingRelayHost, "smtp.provider.test")
	set(model.SettingRelayUsername, "apikey")
	set(model.SettingRelaySigns, "1")
	blob, err := f.cr.EncS("secret", model.SecretRelayPassword, "value_senc", []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, f.st, `INSERT INTO secret (key, value_senc, updated_at) VALUES (?, ?, ?)`, model.SecretRelayPassword, blob, time.Now().Unix())

	cfg, err := LoadRelayConfig(ctx, f.st.DB, f.cr, "veil.test")
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if cfg.Host != "smtp.provider.test" || cfg.Port != 587 || cfg.TLS != RelayStartTLS || cfg.Username != "apikey" ||
		cfg.Password != "hunter2" || !cfg.Signs || cfg.Hostname != "veil.test" {
		t.Fatalf("cfg = %+v", cfg)
	}
	set(model.SettingRelayPort, "465")
	cfg, err = LoadRelayConfig(ctx, f.st.DB, f.cr, "veil.test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS != RelayImplicit || cfg.Port != 465 {
		t.Fatalf("port 465 should imply implicit TLS: %+v", cfg)
	}
	set(model.SettingRelayPort, "abc")
	if _, err := LoadRelayConfig(ctx, f.st.DB, f.cr, "veil.test"); !errors.Is(err, ErrNoEgress) {
		t.Fatalf("bad port: %v", err)
	}
}

func TestBackoffSchedule(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	want := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 4 * time.Hour, 12 * time.Hour, 24 * time.Hour}
	for i, d := range want {
		at, ok := NextAttempt(i+1, now)
		if !ok || at.Sub(now) != d {
			t.Fatalf("attempt %d: at=%v ok=%v", i+1, at.Sub(now), ok)
		}
	}
	if _, ok := NextAttempt(len(want)+1, now); ok {
		t.Fatal("schedule must be exhausted after the last entry")
	}
	if at, ok := NextAttempt(0, now); !ok || at.Sub(now) != time.Minute {
		t.Fatal("attempt 0 is treated as 1")
	}
}
