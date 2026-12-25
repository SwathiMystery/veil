package alias

import (
	"errors"
	"testing"

	"github.com/SwathiMystery/veil/internal/model"
)

func TestTransitionTable(t *testing.T) {
	all := []Status{StatusActive, StatusDisabled, StatusDeleted}
	allowed := map[[2]Status]bool{
		{StatusActive, StatusDisabled}:  true,
		{StatusActive, StatusDeleted}:   true,
		{StatusDisabled, StatusActive}:  true,
		{StatusDisabled, StatusDeleted}: true,
		{StatusDeleted, StatusActive}:   true,
	}
	for _, from := range all {
		for _, to := range all {
			err := Transition(from, to)
			want := from == to || allowed[[2]Status{from, to}]
			if (err == nil) != want {
				t.Errorf("Transition(%s,%s) err=%v want allowed=%v", from, to, err, want)
			}
			if err != nil && !errors.Is(err, ErrTransition) {
				t.Errorf("error type %v", err)
			}
		}
	}
	if Transition(StatusDeleted, StatusDisabled) == nil {
		t.Error("deleted to disabled must fail")
	}
	if !Purgeable(StatusDeleted) || Purgeable(StatusActive) || Purgeable(StatusDisabled) {
		t.Error("Purgeable")
	}
	if err := Reissue(true, false); !errors.Is(err, ErrBurned) {
		t.Errorf("burned reuse: %v", err)
	}
	if err := Reissue(false, true); !errors.Is(err, ErrTaken) {
		t.Errorf("taken: %v", err)
	}
	if err := Reissue(false, false); err != nil {
		t.Errorf("free: %v", err)
	}
	if !ValidPatchStatus(StatusActive) || ValidPatchStatus(StatusDeleted) {
		t.Error("ValidPatchStatus")
	}
}

// TestEvaluateMatrix covers policy x contact status x alias status x
// identity deleted (54 cells) against the ordered rules of 7.6 step 4.
func TestEvaluateMatrix(t *testing.T) {
	expect := func(p Policy, s Status, c ContactStatus, deleted bool) Outcome {
		switch {
		case s != StatusActive:
			return DiscardBlocked
		case deleted:
			return DiscardDeleted
		case c == ContactBlocked:
			return DiscardBlocked
		case p == Approval && c == ContactPending:
			return Hold
		case p == Locked && c != ContactApproved:
			return DiscardBlocked
		}
		return Deliver
	}
	n := 0
	for _, p := range []Policy{Unrestricted, Approval, Locked} {
		for _, s := range []Status{StatusActive, StatusDisabled, StatusDeleted} {
			for _, c := range []ContactStatus{ContactPending, ContactApproved, ContactBlocked} {
				for _, d := range []bool{false, true} {
					n++
					if got, want := Evaluate(p, s, c, d), expect(p, s, c, d); got != want {
						t.Errorf("Evaluate(%s,%s,%s,%v) = %s want %s", p, s, c, d, got, want)
					}
				}
			}
		}
	}
	if n != 54 {
		t.Fatalf("cells = %d", n)
	}
	// Spot checks of the written table.
	if Evaluate(Locked, StatusActive, ContactPending, false) != DiscardBlocked {
		t.Error("locked drops unknown senders silently")
	}
	if Evaluate(Approval, StatusActive, ContactApproved, false) != Deliver {
		t.Error("approval delivers approved")
	}
}

func TestLocalPartValidation(t *testing.T) {
	good := []string{"shop", "shop.k7q2", "a_b-c", "x", "1234"}
	for _, g := range good {
		if err := ValidateLocalPart(g); err != nil {
			t.Errorf("%q: %v", g, err)
		}
	}
	bad := map[string]error{
		"": ErrLocalEmpty, ".shop": ErrLocalDots, "shop.": ErrLocalDots, "a..b": ErrLocalDots,
		"Shop": ErrLocalChars, "sh op": ErrLocalChars, "shop+x": ErrLocalChars, "postmaster": ErrLocalReserved,
		"ra": ErrLocalReserved, string(make([]byte, 65)): ErrLocalTooLong,
	}
	for in, want := range bad {
		if err := ValidateLocalPart(in); !errors.Is(err, want) {
			t.Errorf("%q: %v want %v", in, err, want)
		}
	}
	if NormalizeLocalPart("  Shop ") != "shop" {
		t.Error("NormalizeLocalPart")
	}
	for _, f := range []string{model.AliasFormatWords, model.AliasFormatSite, model.AliasFormatChars, model.AliasFormatUUID} {
		local, err := (defaultGenerator{}).LocalPart(f, "https://www.Shop.Example.com/login")
		if err != nil || ValidateLocalPart(local) != nil {
			t.Errorf("default generator %s: %q %v", f, local, err)
		}
		if f == model.AliasFormatSite && local[:8] != "example." {
			t.Errorf("site format = %q", local)
		}
	}
	if _, err := (defaultGenerator{}).LocalPart(model.AliasFormatCustom, ""); !errors.Is(err, ErrFormat) {
		t.Errorf("custom needs a local part: %v", err)
	}
	for in, want := range map[string]string{
		"<Shop@Alias.Example>": "shop@alias.example",
		" a@b.c ":              "a@b.c",
		"user@bücher.example":  "user@xn--bcher-kva.example",
	} {
		if got, ok := NormalizeEnvelopeAddress(in); !ok || got != want {
			t.Errorf("NormalizeEnvelopeAddress(%q) = %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "<>", "x", "@a.b", "a@", "a b@x.y", "a,b@x.y", "a;b@x.y", "a@x/y.z", "a@-b-.c"} {
		if got, ok := NormalizeEnvelopeAddress(bad); ok {
			t.Errorf("NormalizeEnvelopeAddress(%q) accepted as %q", bad, got)
		}
	}
	if a, ok := NormalizeAddress("Jane@München.example"); !ok || a != "jane@xn--mnchen-3ya.example" {
		t.Errorf("NormalizeAddress = %q %v", a, ok)
	}
	for _, b := range []string{"", "x", "@d", "a@", "a b@c.d"} {
		if _, ok := NormalizeAddress(b); ok {
			t.Errorf("%q should be invalid", b)
		}
	}
	for _, c := range []string{"ra+" + "a2b3c4d5e6f7g2h3i4j5" + "+jane_at_x.com", "ra+a2b3c4d5e6f7g2h3i4j5"} {
		if p := ParseLocalPart(c); p.Kind != LocalReverse || p.Token != "a2b3c4d5e6f7g2h3i4j5" {
			t.Errorf("reverse parse %q = %+v", c, p)
		}
	}
	if p := ParseLocalPart("b+abcdefghijklmnopqrstuvwxyz"); p.Kind != LocalBounce || p.OutboxID != "abcdefghijklmnopqrstuvwxyz" {
		t.Errorf("VERP parse = %+v", p)
	}
	if VERPAddress(VERPPlaceholderID, "d.example") != "b+{outbox_id}@d.example" {
		t.Error("VERP placeholder")
	}
}
