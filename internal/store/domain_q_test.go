package store

import (
	"context"
	"testing"

	"github.com/SwathiMystery/veil/internal/model"
)

// insertAliasFixture writes the minimum identity and alias rows the domain
// and destination queries join against.
func insertAliasFixture(t *testing.T, s *Store, id, domainID, destID, address, status string) {
	t.Helper()
	ctx := context.Background()
	now := Now()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at)
		VALUES (?, X'00', X'00', ?, ?)`, "ident-"+id, now, now)
	if err != nil {
		t.Fatalf("identity fixture: %v", err)
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO alias (id, identity_id, domain_id, local_part, address, format, status,
		destination_id, created_at, updated_at) VALUES (?,?,?,?,?,'words',?,?,?,?)`,
		id, "ident-"+id, domainID, "lp-"+id, address, status, destID, now, now)
	if err != nil {
		t.Fatalf("alias fixture: %v", err)
	}
}

func TestDomainQueries(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)

	d := &model.Domain{ID: "dom1", Name: "example.com", Backend: model.BackendCloudflareRules, CFZoneID: "zone1"}
	if err := InsertDomain(ctx, s.DB, d); err != nil {
		t.Fatal(err)
	}
	if d.ReplyDomain != "example.com" || d.CatchAll != model.CatchAllReject || d.CreatedAt == 0 {
		t.Fatalf("defaults not applied: %+v", d)
	}
	got, err := GetDomain(ctx, s.DB, "dom1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "example.com" || got.CFZoneID != "zone1" || got.DKIMSelector != "" || got.DNSOK {
		t.Fatalf("unexpected row: %+v", got)
	}
	if _, err := GetDomain(ctx, s.DB, "nope"); !IsNoRows(err) {
		t.Fatalf("missing domain: %v", err)
	}
	byName, err := GetDomainByName(ctx, s.DB, "example.com")
	if err != nil || byName.ID != "dom1" {
		t.Fatalf("by name: %v %+v", err, byName)
	}

	if err := SetDomainDKIM(ctx, s.DB, "dom1", "veil1", []byte{1, 2, 3}, "v=DKIM1; k=rsa; p=AAA"); err != nil {
		t.Fatal(err)
	}
	if err := SetDomainWorkerSecret(ctx, s.DB, "dom1", []byte{9, 9}); err != nil {
		t.Fatal(err)
	}
	if err := SetDomainDNS(ctx, s.DB, "dom1", true, 1234); err != nil {
		t.Fatal(err)
	}
	if err := SetDomainRulesCount(ctx, s.DB, "dom1", 7, 5678); err != nil {
		t.Fatal(err)
	}
	got, _ = GetDomain(ctx, s.DB, "dom1")
	if got.DKIMSelector != "veil1" || string(got.DKIMPrivSenc) != "\x01\x02\x03" || got.DKIMPubTXT != "v=DKIM1; k=rsa; p=AAA" {
		t.Fatalf("dkim not stored: %+v", got)
	}
	if string(got.WorkerSecretSenc) != "\x09\x09" || !got.DNSOK || got.DNSCheckedAt != 1234 || got.CFRulesCount != 7 || got.ReconciledAt != 5678 {
		t.Fatalf("updates not stored: %+v", got)
	}

	got.Backend = model.BackendCloudflareWorker
	got.CatchAll = model.CatchAllAutoCreate
	got.CatchAllRegex = "^shop-"
	got.ReplyDomain = "reply.example.com"
	if err := UpdateDomainSettings(ctx, s.DB, got); err != nil {
		t.Fatal(err)
	}
	got, _ = GetDomain(ctx, s.DB, "dom1")
	if got.Backend != model.BackendCloudflareWorker || got.CatchAll != model.CatchAllAutoCreate || got.CatchAllRegex != "^shop-" || got.ReplyDomain != "reply.example.com" {
		t.Fatalf("settings not updated: %+v", got)
	}
	if err := UpdateDomainSettings(ctx, s.DB, &model.Domain{ID: "nope", Backend: model.BackendNativeSMTP, CatchAll: "reject", ReplyDomain: "x"}); !IsNoRows(err) {
		t.Fatalf("update missing: %v", err)
	}

	if err := InsertDomain(ctx, s.DB, &model.Domain{ID: "dom2", Name: "b.example", Backend: model.BackendNativeSMTP}); err != nil {
		t.Fatal(err)
	}
	all, err := ListDomains(ctx, s.DB)
	if err != nil || len(all) != 2 || all[0].Name != "b.example" {
		t.Fatalf("list: %v %+v", err, all)
	}
	native, err := ListDomainsByBackend(ctx, s.DB, model.BackendNativeSMTP)
	if err != nil || len(native) != 1 || native[0].ID != "dom2" {
		t.Fatalf("by backend: %v %+v", err, native)
	}
	if err := InsertDomain(ctx, s.DB, &model.Domain{ID: "dom3", Name: "example.com", Backend: model.BackendNativeSMTP}); !IsUnique(err) {
		t.Fatalf("duplicate name: %v", err)
	}

	// Aliases block delete.
	if err := InsertDestination(ctx, s.DB, &model.Destination{ID: "dst1", Kind: "email", Address: "me@gmail.com"}); err != nil {
		t.Fatal(err)
	}
	insertAliasFixture(t, s, "al1", "dom1", "dst1", "al1@example.com", "active")
	insertAliasFixture(t, s, "al2", "dom1", "dst1", "al2@example.com", "deleted")
	n, err := CountDomainAliases(ctx, s.DB, "dom1")
	if err != nil || n != 2 {
		t.Fatalf("count aliases: %v %d", err, n)
	}
	if err := DeleteDomain(ctx, s.DB, "dom1"); err == nil || !IsConstraint(err) {
		t.Fatalf("delete with aliases should fail with a constraint error: %v", err)
	}
	aliases, err := AliasesForDomain(ctx, s.DB, "dom1")
	if err != nil || len(aliases) != 2 || aliases[0].ID != "al1" || aliases[1].Status != "deleted" {
		t.Fatalf("aliases for domain: %v %+v", err, aliases)
	}
	if err := SetAliasBackendRef(ctx, s.DB, "al1", "rule-1", 99); err != nil {
		t.Fatal(err)
	}
	aliases, _ = AliasesForDomain(ctx, s.DB, "dom1")
	if aliases[0].CFRuleID != "rule-1" {
		t.Fatalf("rule id not stored: %+v", aliases[0])
	}
	if err := SetAliasBackendError(ctx, s.DB, "al1", "cloudflare: 500"); err != nil {
		t.Fatal(err)
	}
	var backendErr string
	if err := s.DB.QueryRowContext(ctx, `SELECT backend_error FROM alias WHERE id = 'al1'`).Scan(&backendErr); err != nil || backendErr != "cloudflare: 500" {
		t.Fatalf("backend error: %v %q", err, backendErr)
	}
	if err := SetAliasBackendRef(ctx, s.DB, "missing", "r", 1); !IsNoRows(err) {
		t.Fatalf("missing alias: %v", err)
	}

	if err := DeleteDomain(ctx, s.DB, "dom2"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteDomain(ctx, s.DB, "dom2"); !IsNoRows(err) {
		t.Fatalf("second delete: %v", err)
	}
}
