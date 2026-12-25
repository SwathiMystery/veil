package ids

import (
	"regexp"
	"testing"
)

func TestNewShape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := New()
		if !Valid(id) {
			t.Fatalf("invalid id %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestEncodeKnown(t *testing.T) {
	var zero [16]byte
	if got := Encode(zero); got != "aaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("zero bytes encode to %q", got)
	}
	var ff [16]byte
	for i := range ff {
		ff[i] = 0xff
	}
	if got := Encode(ff); got != "77777777777777777777777774" {
		t.Fatalf("ff bytes encode to %q", got)
	}
}

func TestValid(t *testing.T) {
	bad := []string{"", "short", "AAAAAAAAAAAAAAAAAAAAAAAAAA", "aaaaaaaaaaaaaaaaaaaaaaaaa1", "aaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	for _, s := range bad {
		if Valid(s) {
			t.Errorf("Valid(%q) = true", s)
		}
	}
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestUUIDv4(t *testing.T) {
	for i := 0; i < 200; i++ {
		u := UUIDv4()
		if !uuidRE.MatchString(u) {
			t.Fatalf("bad uuid %q", u)
		}
	}
	var b [16]byte
	for i := range b {
		b[i] = 0xff
	}
	if got := FormatUUID(b); got != "ffffffff-ffff-4fff-bfff-ffffffffffff" {
		t.Fatalf("FormatUUID = %q", got)
	}
}
