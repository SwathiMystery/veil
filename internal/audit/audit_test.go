package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/store"
)

func TestHashAndRedact(t *testing.T) {
	sum := sha256.Sum256([]byte("alice@example.com"))
	want := hex.EncodeToString(sum[:3]) + "@example.com"
	if got := Hash("Alice@Example.COM "); got != want {
		t.Fatalf("Hash = %q want %q", got, want)
	}
	if len(strings.Split(want, "@")[0]) != 6 {
		t.Fatal("hash prefix length")
	}
	if Hash("nodomain") == "" || strings.Contains(Hash("nodomain"), "@") {
		t.Fatal("Hash without domain")
	}
	in := "forwarded <alice@example.com> to bob.smith+x@mail.example.org; sender a@b"
	out := Redact(in)
	if strings.Contains(out, "alice@") || strings.Contains(out, "bob.smith") {
		t.Fatalf("Redact leaked: %s", out)
	}
	if !strings.Contains(out, want) || !strings.Contains(out, "@mail.example.org") || !strings.Contains(out, "sender a@b") {
		t.Fatalf("Redact shape: %s", out)
	}
	if Redact("no address here") != "no address here" {
		t.Fatal("Redact changed plain text")
	}
}

func TestLogAndList(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := New(st, nil)
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	i := 0
	l.SetClock(func() time.Time { i++; return base.Add(time.Duration(i) * time.Second) })
	l.Log(ctx, "", EventLoginOK, "from 127.0.0.1")
	l.Log(ctx, "session:abcdefgh", EventLogout, "")
	l.Log(ctx, "token:pfx", "fill", "alias alice@example.com filled")
	// A cancelled request context still writes.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	l.Log(cctx, "system", "lock", "")

	all, err := l.List(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 {
		t.Fatalf("got %d rows", len(all))
	}
	if all[0].Event != "lock" || all[3].Event != EventLoginOK || all[3].Actor != ActorSystem {
		t.Fatalf("order or actor: %+v", all)
	}
	if strings.Contains(all[1].Detail, "alice@") || !strings.Contains(all[1].Detail, "@example.com") {
		t.Fatalf("detail not hashed: %q", all[1].Detail)
	}
	if all[2].Detail != "" {
		t.Fatalf("empty detail = %q", all[2].Detail)
	}
	page, err := l.List(ctx, 2, all[0].ID)
	if err != nil || len(page) != 2 || page[0].ID != all[1].ID {
		t.Fatalf("paging: %v %+v", err, page)
	}
	n, err := l.Prune(ctx, 0)
	if err != nil || n != 4 {
		t.Fatalf("Prune = %d %v", n, err)
	}
	// No store: logging is a no-op that does not panic.
	nl := New(nil, nil)
	nl.Log(ctx, "system", "x", "y")
	if rows, err := nl.List(ctx, 10, 0); err != nil || rows != nil {
		t.Fatal("nil store List")
	}
}
