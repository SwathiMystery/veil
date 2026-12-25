package store

import (
	"context"
	"testing"

	"github.com/SwathiMystery/veil/internal/model"
)

func TestDestinationQueries(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)

	d := &model.Destination{ID: "dst1", Kind: model.DestinationEmail, Address: "me@gmail.com"}
	if err := InsertDestination(ctx, s.DB, d); err != nil {
		t.Fatal(err)
	}
	if d.CreatedAt == 0 {
		t.Fatal("created_at not defaulted")
	}
	if err := InsertDestination(ctx, s.DB, &model.Destination{ID: "dst2", Kind: model.DestinationEmail, Address: "me@gmail.com"}); !IsUnique(err) {
		t.Fatalf("duplicate address: %v", err)
	}
	got, err := GetDestination(ctx, s.DB, "dst1")
	if err != nil || got.Address != "me@gmail.com" || got.VerifiedAt != 0 || got.IsDefault {
		t.Fatalf("get: %v %+v", err, got)
	}
	if _, err := GetDestination(ctx, s.DB, "nope"); !IsNoRows(err) {
		t.Fatalf("missing: %v", err)
	}
	byAddr, err := GetDestinationByAddress(ctx, s.DB, "me@gmail.com")
	if err != nil || byAddr.ID != "dst1" {
		t.Fatalf("by address: %v %+v", err, byAddr)
	}

	// Code flow: set, attempts, burn at five, verify clears.
	if err := SetDestinationVerifyCode(ctx, s.DB, "dst1", []byte("hmac"), 1000); err != nil {
		t.Fatal(err)
	}
	got, _ = GetDestination(ctx, s.DB, "dst1")
	if string(got.VerifyCodeHMAC) != "hmac" || got.VerifyExpiresAt != 1000 || got.VerifyAttempts != 0 {
		t.Fatalf("code not stored: %+v", got)
	}
	for i := 1; i <= 4; i++ {
		n, err := IncDestinationVerifyAttempts(ctx, s.DB, "dst1", 5)
		if err != nil || n != int64(i) {
			t.Fatalf("attempt %d: %v %d", i, err, n)
		}
	}
	got, _ = GetDestination(ctx, s.DB, "dst1")
	if got.VerifyCodeHMAC == nil {
		t.Fatal("code burned too early")
	}
	if n, err := IncDestinationVerifyAttempts(ctx, s.DB, "dst1", 5); err != nil || n != 5 {
		t.Fatalf("fifth attempt: %v %d", err, n)
	}
	got, _ = GetDestination(ctx, s.DB, "dst1")
	if got.VerifyCodeHMAC != nil || got.VerifyExpiresAt != 0 {
		t.Fatalf("code not burned: %+v", got)
	}
	if _, err := IncDestinationVerifyAttempts(ctx, s.DB, "nope", 5); !IsNoRows(err) {
		t.Fatalf("missing attempts: %v", err)
	}

	if err := SetDestinationVerifyCode(ctx, s.DB, "dst1", []byte("h2"), 2000); err != nil {
		t.Fatal(err)
	}
	if err := MarkDestinationVerified(ctx, s.DB, "dst1", 777, false); err != nil {
		t.Fatal(err)
	}
	got, _ = GetDestination(ctx, s.DB, "dst1")
	if got.VerifiedAt != 777 || got.VerifyCodeHMAC != nil || got.VerifyExpiresAt != 0 || got.CFVerifiedAt != 0 {
		t.Fatalf("verified: %+v", got)
	}

	// Cloudflare address polling.
	if err := SetDestinationCF(ctx, s.DB, "dst1", "cfaddr", 5000); err != nil {
		t.Fatal(err)
	}
	pending, err := DestinationsPendingCFPoll(ctx, s.DB, 4999)
	if err != nil || len(pending) != 1 || pending[0].CFAddressID != "cfaddr" {
		t.Fatalf("pending: %v %+v", err, pending)
	}
	pending, _ = DestinationsPendingCFPoll(ctx, s.DB, 5000)
	if len(pending) != 0 {
		t.Fatalf("expired poll still listed: %+v", pending)
	}
	if err := MarkDestinationVerified(ctx, s.DB, "dst1", 888, true); err != nil {
		t.Fatal(err)
	}
	got, _ = GetDestination(ctx, s.DB, "dst1")
	if got.VerifiedAt != 777 || got.CFVerifiedAt != 888 || got.CFPollUntil != 0 {
		t.Fatalf("cf verified keeps earlier verified_at: %+v", got)
	}
	pending, _ = DestinationsPendingCFPoll(ctx, s.DB, 0)
	if len(pending) != 0 {
		t.Fatalf("verified still pending: %+v", pending)
	}
	if err := SetDestinationCF(ctx, s.DB, "dst1", "cfaddr2", 9000); err != nil {
		t.Fatal(err)
	}
	got, _ = GetDestination(ctx, s.DB, "dst1")
	if got.CFVerifiedAt != 0 || got.CFAddressID != "cfaddr2" || got.CFPollUntil != 9000 {
		t.Fatalf("resend resets cf state: %+v", got)
	}
	if err := ClearDestinationCFPoll(ctx, s.DB, "dst1"); err != nil {
		t.Fatal(err)
	}
	got, _ = GetDestination(ctx, s.DB, "dst1")
	if got.CFPollUntil != 0 || got.CFAddressID != "cfaddr2" {
		t.Fatalf("clear poll: %+v", got)
	}

	// Default handling.
	if err := InsertDestination(ctx, s.DB, &model.Destination{ID: "dst3", Kind: model.DestinationEmail, Address: "other@example.org", IsDefault: true}); err != nil {
		t.Fatal(err)
	}
	if err := SetDefaultDestination(ctx, s.DB, "dst1"); err != nil {
		t.Fatal(err)
	}
	list, err := ListDestinations(ctx, s.DB)
	if err != nil || len(list) != 2 || list[0].ID != "dst1" || !list[0].IsDefault || list[1].IsDefault {
		t.Fatalf("default ordering: %v %+v", err, list)
	}
	if err := SetDefaultDestination(ctx, s.DB, "nope"); !IsNoRows(err) {
		t.Fatalf("default missing: %v", err)
	}

	// In use blocks delete.
	if err := InsertDomain(ctx, s.DB, &model.Domain{ID: "dom1", Name: "example.com", Backend: model.BackendNativeSMTP}); err != nil {
		t.Fatal(err)
	}
	insertAliasFixture(t, s, "al1", "dom1", "dst1", "al1@example.com", "active")
	n, err := CountDestinationAliases(ctx, s.DB, "dst1")
	if err != nil || n != 1 {
		t.Fatalf("count: %v %d", err, n)
	}
	if err := DeleteDestination(ctx, s.DB, "dst1"); err == nil || !IsConstraint(err) {
		t.Fatalf("delete in use: %v", err)
	}
	if err := DeleteDestination(ctx, s.DB, "dst3"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteDestination(ctx, s.DB, "dst3"); !IsNoRows(err) {
		t.Fatalf("second delete: %v", err)
	}
}
