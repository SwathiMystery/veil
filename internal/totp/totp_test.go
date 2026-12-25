package totp

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// RFC 4226 Appendix D: HOTP with secret "12345678901234567890", 6 digits.
func TestRFC4226Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := HOTP(secret, uint64(i), 6, SHA1); got != w {
			t.Errorf("HOTP(%d) = %s, want %s", i, got, w)
		}
	}
}

// RFC 6238 Appendix B: 8 digits, period 30, the three listed secrets.
func TestRFC6238Vectors(t *testing.T) {
	times := []int64{59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000}
	cases := []struct {
		alg    string
		secret string
		codes  []string
	}{
		{SHA1, "12345678901234567890", []string{"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"}},
		{SHA256, "12345678901234567890123456789012", []string{"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"}},
		{SHA512, "1234567890123456789012345678901234567890123456789012345678901234", []string{"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"}},
	}
	for _, c := range cases {
		k := &Key{Secret: []byte(c.secret), Algorithm: c.alg, Digits: 8, Period: 30}
		if err := k.Validate(); err != nil {
			t.Fatal(err)
		}
		for i, ts := range times {
			if got := k.Code(time.Unix(ts, 0)); got != c.codes[i] {
				t.Errorf("%s at %d = %s, want %s", c.alg, ts, got, c.codes[i])
			}
		}
	}
}

func TestDigitsAndPeriods(t *testing.T) {
	for d := 6; d <= 10; d++ {
		k, err := New("JBSWY3DPEHPK3PXP", "x", "y", d, 30, "")
		if err != nil {
			t.Fatal(err)
		}
		if code := k.Code(time.Unix(1234567890, 0)); len(code) != d {
			t.Errorf("digits %d: code %q", d, code)
		}
	}
	for _, p := range []int{15, 30, 60} {
		k, err := New("JBSWY3DPEHPK3PXP", "", "", 6, p, SHA1)
		if err != nil {
			t.Fatal(err)
		}
		if k.Counter(time.Unix(int64(p*7+3), 0)) != 7 {
			t.Errorf("period %d counter", p)
		}
		code, left := k.Now(time.Unix(int64(p*7+3), 0))
		if left != p-3 || len(code) != 6 {
			t.Errorf("period %d: left %d code %q", p, left, code)
		}
		if _, left := k.Now(time.Unix(int64(p*7), 0)); left != p {
			t.Errorf("period %d: left at boundary %d", p, left)
		}
	}
	for _, bad := range []struct{ d, p int }{{5, 30}, {11, 30}, {6, 4}, {6, 301}} {
		if _, err := New("JBSWY3DPEHPK3PXP", "", "", bad.d, bad.p, SHA1); !errors.Is(err, ErrInvalid) {
			t.Errorf("digits %d period %d accepted", bad.d, bad.p)
		}
	}
	if _, err := New("JBSWY3DPEHPK3PXP", "", "", 6, 30, "MD5"); !errors.Is(err, ErrInvalid) {
		t.Error("MD5 accepted")
	}
}

func TestDecodeSecret(t *testing.T) {
	a, err := DecodeSecret("jbsw y3dp-ehpk 3pxp")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DecodeSecret("JBSWY3DPEHPK3PXP====")
	if string(a) != "Hello!\xde\xad\xbe\xef" || string(a) != string(b) {
		t.Fatalf("decode = %q %q", a, b)
	}
	for _, bad := range []string{"", "   ", "1890", "JBSW!"} {
		if _, err := DecodeSecret(bad); !errors.Is(err, ErrSecret) {
			t.Errorf("%q accepted", bad)
		}
	}
	if EncodeSecret(a) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("encode = %s", EncodeSecret(a))
	}
}

func TestURIRoundTrip(t *testing.T) {
	in := "otpauth://totp/Example%20Corp:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Corp&algorithm=SHA256&digits=8&period=60"
	k, err := ParseURI(in)
	if err != nil {
		t.Fatal(err)
	}
	if k.Issuer != "Example Corp" || k.Account != "alice@example.com" || k.Algorithm != SHA256 || k.Digits != 8 || k.Period != 60 {
		t.Fatalf("parsed %+v", k)
	}
	out := k.URI()
	k2, err := ParseURI(out)
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if k2.URI() != out || string(k2.Secret) != string(k.Secret) || k2.Issuer != k.Issuer || k2.Account != k.Account {
		t.Fatalf("round trip: %s vs %s", out, k2.URI())
	}
	if !strings.HasPrefix(out, "otpauth://totp/Example%20Corp:alice@example.com?") {
		t.Fatalf("uri = %s", out)
	}

	// Defaults, label without issuer, lower case secret.
	k, err = ParseURI("otpauth://totp/bob?secret=jbswy3dpehpk3pxp")
	if err != nil {
		t.Fatal(err)
	}
	if k.Issuer != "" || k.Account != "bob" || k.Algorithm != SHA1 || k.Digits != 6 || k.Period != 30 {
		t.Fatalf("defaults %+v", k)
	}
	// Query issuer wins over the label issuer.
	k, _ = ParseURI("otpauth://totp/Old:bob?secret=JBSWY3DPEHPK3PXP&issuer=New")
	if k.Issuer != "New" {
		t.Fatalf("issuer = %q", k.Issuer)
	}
	for _, bad := range []string{
		"https://totp/bob?secret=JBSWY3DPEHPK3PXP",
		"otpauth://hotp/bob?secret=JBSWY3DPEHPK3PXP&counter=1",
		"otpauth://totp/bob",
		"otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&digits=abc",
		"otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&period=0x",
		"otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&digits=4",
		"otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
		"::not a uri",
	} {
		if _, err := ParseURI(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted (%v)", bad, err)
		}
	}
}

func TestVerify(t *testing.T) {
	k, _ := New("JBSWY3DPEHPK3PXP", "", "", 6, 30, SHA1)
	now := time.Unix(1234567890, 0)
	code := k.Code(now)
	if !k.Verify(code, now, 0) {
		t.Fatal("current code rejected")
	}
	prev := k.Code(now.Add(-30 * time.Second))
	if k.Verify(prev, now, 0) || !k.Verify(prev, now, 1) {
		t.Fatal("skew handling")
	}
	if k.Verify("000000", now, 1) && k.Verify("999999", now, 1) {
		t.Fatal("accepts anything")
	}
}
