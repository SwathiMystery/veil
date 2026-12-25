package alias

import (
	"strings"
	"testing"
)

func TestEvaluate(t *testing.T) {
	cases := []struct {
		policy  Policy
		status  Status
		contact ContactStatus
		deleted bool
		want    Outcome
	}{
		{Unrestricted, StatusActive, ContactPending, false, Deliver},
		{Unrestricted, StatusActive, ContactApproved, false, Deliver},
		{Unrestricted, StatusActive, ContactBlocked, false, DiscardBlocked},
		{Approval, StatusActive, ContactPending, false, Hold},
		{Approval, StatusActive, ContactApproved, false, Deliver},
		{Approval, StatusActive, ContactBlocked, false, DiscardBlocked},
		{Locked, StatusActive, ContactPending, false, DiscardBlocked},
		{Locked, StatusActive, ContactApproved, false, Deliver},
		{Locked, StatusActive, ContactBlocked, false, DiscardBlocked},
		{Unrestricted, StatusDisabled, ContactApproved, false, DiscardBlocked},
		{Unrestricted, StatusDeleted, ContactApproved, false, DiscardBlocked},
		{Unrestricted, StatusActive, ContactApproved, true, DiscardDeleted},
		{Approval, StatusActive, ContactPending, true, DiscardDeleted},
	}
	for _, c := range cases {
		if got := Evaluate(c.policy, c.status, c.contact, c.deleted); got != c.want {
			t.Errorf("Evaluate(%s,%s,%s,%v) = %s want %s", c.policy, c.status, c.contact, c.deleted, got, c.want)
		}
	}
}

func TestReverseHelpers(t *testing.T) {
	tok, err := NewReverseToken()
	if err != nil || !ValidReverseToken(tok) {
		t.Fatalf("token %q %v", tok, err)
	}
	if ReverseAlias(tok, "r.example.com") != "ra+"+tok+"@r.example.com" {
		t.Fatal("ReverseAlias")
	}
	got := ReverseAliasWithSender(tok, "Jane.Doe+x@Store.COM", "r.example.com")
	if got != "ra+"+tok+"+jane.doe-x_at_store.com@r.example.com" {
		t.Fatalf("with sender = %q", got)
	}
	if VERPAddress("abc", "example.com") != "b+abc@example.com" {
		t.Fatal("VERP")
	}
	for _, r := range []string{"ra", "RA", "postmaster+x", "veil", "no-reply"} {
		if !IsReserved(r) {
			t.Errorf("%q should be reserved", r)
		}
	}
	if IsReserved("shopping") {
		t.Error("shopping reserved")
	}
}

func TestParseLocalPart(t *testing.T) {
	tok := strings.Repeat("a", 20)
	id := strings.Repeat("b", 26)
	cases := []struct {
		in   string
		want Parsed
	}{
		{"shop", Parsed{Kind: LocalAlias, Base: "shop"}},
		{"Shop+News", Parsed{Kind: LocalAlias, Base: "shop", Extension: "news"}},
		{"shop+someone=their.example", Parsed{Kind: LocalAlias, Base: "shop", Extension: "someone=their.example", InitiateTo: "someone@their.example"}},
		{"shop+bad=nodot", Parsed{Kind: LocalAlias, Base: "shop", Extension: "bad=nodot"}},
		{"ra+" + tok, Parsed{Kind: LocalReverse, Token: tok}},
		{"ra+" + tok + "+jane_at_store.com", Parsed{Kind: LocalReverse, Token: tok, Extension: "jane_at_store.com"}},
		{"ra+short", Parsed{Kind: LocalInvalid}},
		{"ra+" + strings.ToUpper(tok), Parsed{Kind: LocalReverse, Token: tok}},
		{"b+" + id, Parsed{Kind: LocalBounce, OutboxID: id}},
		{"b+nope", Parsed{Kind: LocalInvalid}},
		{"", Parsed{Kind: LocalInvalid}},
		{"+ext", Parsed{Kind: LocalInvalid}},
		{"has space", Parsed{Kind: LocalInvalid}},
		{strings.Repeat("x", 65), Parsed{Kind: LocalInvalid}},
	}
	for _, c := range cases {
		if got := ParseLocalPart(c.in); got != c.want {
			t.Errorf("ParseLocalPart(%q) = %+v want %+v", c.in, got, c.want)
		}
	}
	l, d, ok := SplitAddress(" Foo@Example.COM ")
	if !ok || l != "foo" || d != "example.com" {
		t.Fatalf("SplitAddress = %q %q %v", l, d, ok)
	}
	for _, bad := range []string{"", "nodomain", "@x", "x@"} {
		if _, _, ok := SplitAddress(bad); ok {
			t.Errorf("SplitAddress(%q) ok", bad)
		}
	}
}
