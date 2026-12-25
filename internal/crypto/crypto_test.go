package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func testKey(t *testing.T) []byte {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRoundTripVAndS(t *testing.T) {
	key := testKey(t)
	aad := AAD("identity", "abc", "label_enc")
	for _, class := range []Class{ClassV, ClassS} {
		pt := []byte("hello vault")
		blob, err := WrapClass(class, key, pt, aad)
		if err != nil {
			t.Fatalf("WrapClass(%d): %v", class, err)
		}
		if got, _ := ClassOf(blob); got != class {
			t.Fatalf("class byte = %d want %d", got, class)
		}
		if len(blob) != 1+NonceSize+len(pt)+TagSize {
			t.Fatalf("blob length %d", len(blob))
		}
		out, err := Unwrap(key, blob, aad)
		if err != nil {
			t.Fatalf("Unwrap: %v", err)
		}
		if !bytes.Equal(out, pt) {
			t.Fatalf("round trip mismatch: %q", out)
		}
		out, err = UnwrapClass(class, key, blob, aad)
		if err != nil || !bytes.Equal(out, pt) {
			t.Fatalf("UnwrapClass: %v %q", err, out)
		}
		other := ClassV
		if class == ClassV {
			other = ClassS
		}
		if _, err := UnwrapClass(other, key, blob, aad); !errors.Is(err, ErrClass) {
			t.Fatalf("UnwrapClass wrong class err = %v", err)
		}
	}
	// Wrap defaults to V.
	blob, err := Wrap(key, []byte("x"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if blob[0] != byte(ClassV) {
		t.Fatalf("Wrap class = %d", blob[0])
	}
	// Two wraps of the same plaintext differ (random nonce).
	blob2, _ := Wrap(key, []byte("x"), aad)
	if bytes.Equal(blob, blob2) {
		t.Fatal("nonce reuse")
	}
	// Empty plaintext is allowed.
	e, err := Wrap(key, nil, aad)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := Unwrap(key, e, aad); err != nil || len(out) != 0 {
		t.Fatalf("empty round trip: %v %v", out, err)
	}
	// M class blobs are refused by Unwrap and WrapClass.
	if _, err := WrapClass(ClassM, key, []byte("x"), aad); !errors.Is(err, ErrClass) {
		t.Fatalf("WrapClass(M) err = %v", err)
	}
	if _, err := Unwrap(key, []byte{byte(ClassM), 1, 2, 3}, aad); !errors.Is(err, ErrClass) {
		t.Fatalf("Unwrap(M) err = %v", err)
	}
	if _, err := Unwrap(key[:16], blob, aad); !errors.Is(err, ErrKeySize) {
		t.Fatalf("short key err = %v", err)
	}
	if _, err := Unwrap(key, blob[:10], aad); !errors.Is(err, ErrFormat) {
		t.Fatalf("short blob err = %v", err)
	}
	if _, err := Unwrap(key, nil, aad); !errors.Is(err, ErrFormat) {
		t.Fatalf("nil blob err = %v", err)
	}
}

func TestRoundTripM(t *testing.T) {
	pub, priv, err := GenerateMailboxKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != PubSize || len(priv) != 32 {
		t.Fatalf("key sizes %d %d", len(pub), len(priv))
	}
	aad := AAD("message", "m1", "subject_enc")
	pt := []byte("Your code is 123456")
	blob, err := Seal(pub, pt, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if blob[0] != byte(ClassM) {
		t.Fatalf("class = %d", blob[0])
	}
	if len(blob) != 1+PubSize+NonceSize+len(pt)+TagSize {
		t.Fatalf("blob length %d", len(blob))
	}
	out, err := Open(priv, blob, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(out, pt) {
		t.Fatalf("mismatch %q", out)
	}
	// Another mailbox key cannot open it.
	_, priv2, _ := GenerateMailboxKey()
	if _, err := Open(priv2, blob, aad); !errors.Is(err, ErrTamper) {
		t.Fatalf("Open with other key err = %v", err)
	}
	// V blobs are refused by Open.
	key := testKey(t)
	v, _ := Wrap(key, pt, aad)
	if _, err := Open(priv, v, aad); !errors.Is(err, ErrClass) {
		t.Fatalf("Open(V) err = %v", err)
	}
	if _, err := Open(priv, blob[:40], aad); !errors.Is(err, ErrFormat) {
		t.Fatalf("Open short err = %v", err)
	}
	if _, err := Seal(pub[:5], pt, aad); err == nil {
		t.Fatal("Seal accepted a short public key")
	}
}

func TestTamperEveryByte(t *testing.T) {
	key := testKey(t)
	aad := AAD("identity", "row", "col")
	pt := []byte("tamper me")
	blob, err := Wrap(key, pt, aad)
	if err != nil {
		t.Fatal(err)
	}
	for i := range blob {
		bad := append([]byte(nil), blob...)
		bad[i] ^= 0x01
		if _, err := Unwrap(key, bad, aad); err == nil {
			t.Fatalf("flipping byte %d went undetected", i)
		}
		bad[i] = blob[i] ^ 0xff
		if _, err := Unwrap(key, bad, aad); err == nil {
			t.Fatalf("inverting byte %d went undetected", i)
		}
	}
	// Relabelling V as S with the same key must fail because the class byte
	// is authenticated.
	relabel := append([]byte(nil), blob...)
	relabel[0] = byte(ClassS)
	if _, err := Unwrap(key, relabel, aad); !errors.Is(err, ErrTamper) {
		t.Fatalf("relabel err = %v", err)
	}
	// Truncating the tag fails.
	if _, err := Unwrap(key, blob[:len(blob)-1], aad); err == nil {
		t.Fatal("truncated blob accepted")
	}

	pub, priv, _ := GenerateMailboxKey()
	m, err := Seal(pub, pt, aad)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m {
		bad := append([]byte(nil), m...)
		bad[i] ^= 0x01
		if _, err := Open(priv, bad, aad); err == nil {
			t.Fatalf("flipping M byte %d went undetected", i)
		}
	}
}

func TestAADMismatch(t *testing.T) {
	key := testKey(t)
	pt := []byte("bound")
	blob, _ := Wrap(key, pt, AAD("identity", "row1", "label_enc"))
	cases := map[string]string{
		"table":  AAD("contact", "row1", "label_enc"),
		"row":    AAD("identity", "row2", "label_enc"),
		"column": AAD("identity", "row1", "notes_enc"),
		"empty":  "",
	}
	for name, aad := range cases {
		if _, err := Unwrap(key, blob, aad); !errors.Is(err, ErrTamper) {
			t.Errorf("%s mismatch: err = %v", name, err)
		}
	}
	if _, err := Unwrap(key, blob, AAD("identity", "row1", "label_enc")); err != nil {
		t.Fatalf("correct aad: %v", err)
	}
	pub, priv, _ := GenerateMailboxKey()
	m, _ := Seal(pub, pt, AAD("message", "m1", "raw_enc"))
	for name, aad := range map[string]string{
		"table":  AAD("message_blob", "m1", "raw_enc"),
		"row":    AAD("message", "m2", "raw_enc"),
		"column": AAD("message", "m1", "subject_enc"),
	} {
		if _, err := Open(priv, m, aad); !errors.Is(err, ErrTamper) {
			t.Errorf("M %s mismatch: err = %v", name, err)
		}
	}
	if got := AAD("t", "i", "c"); got != "veil:t:i:c:v1" {
		t.Fatalf("AAD = %q", got)
	}
}

func TestParamsFloor(t *testing.T) {
	if err := DefaultParams.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	ok := Params{MemKiB: 19456, Time: 2, Par: 1}
	if err := ok.Validate(); err != nil {
		t.Fatalf("floor itself must validate: %v", err)
	}
	top := Params{MemKiB: MaxMemKiB, Time: MaxTime, Par: 1}
	if err := top.Validate(); err != nil {
		t.Fatalf("ceiling itself must validate: %v", err)
	}
	bad := []Params{
		{MemKiB: 19455, Time: 2, Par: 1},
		{MemKiB: 65536, Time: 1, Par: 1},
		{MemKiB: MaxMemKiB + 1, Time: 3, Par: 1},
		{MemKiB: 67108864, Time: 3, Par: 1}, // 64 GiB
		{MemKiB: 65536, Time: MaxTime + 1, Par: 1},
		{MemKiB: 1<<32 - 1, Time: 1<<32 - 1, Par: 1},
		{MemKiB: 65536, Time: 3, Par: 0},
		{MemKiB: 65536, Time: 3, Par: 256},
		{},
	}
	for _, p := range bad {
		if err := p.Validate(); !errors.Is(err, ErrParams) {
			t.Errorf("%+v validated: %v", p, err)
		}
	}
}

func TestDeriveKEK(t *testing.T) {
	// Small parameters keep the test fast; the floor is enforced by Validate,
	// not by DeriveKEK.
	p := Params{MemKiB: 64, Time: 1, Par: 1}
	salt := mustHex(t, "000102030405060708090a0b0c0d0e0f")
	k1 := DeriveKEK([]byte("correct horse"), salt, p)
	k2 := DeriveKEK([]byte("correct horse"), salt, p)
	if len(k1) != KeySize || !bytes.Equal(k1, k2) {
		t.Fatalf("not deterministic: %x %x", k1, k2)
	}
	if bytes.Equal(k1, DeriveKEK([]byte("wrong horse"), salt, p)) {
		t.Fatal("password did not matter")
	}
	salt2 := mustHex(t, "ffffffffffffffffffffffffffffffff")
	if bytes.Equal(k1, DeriveKEK([]byte("correct horse"), salt2, p)) {
		t.Fatal("salt did not matter")
	}
	// Zero params fall back to defaults instead of panicking (slow path, run
	// once).
	if testing.Short() {
		return
	}
	if k := DeriveKEK([]byte("pw"), salt, Params{}); len(k) != KeySize {
		t.Fatal("default params")
	}
}

func TestRecordAndRecoveryKEK(t *testing.T) {
	vk := mustHex(t, "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	rk := RecordKey(vk)
	if len(rk) != KeySize || bytes.Equal(rk, vk) {
		t.Fatalf("RecordKey = %x", rk)
	}
	if bytes.Equal(rk, RecoveryKEK(vk)) {
		t.Fatal("record and recovery derivations collide")
	}
	if !bytes.Equal(rk, HKDF(vk, nil, InfoRecords, 32)) {
		t.Fatal("RecordKey is not HKDF(vk, nil, veil/records/v1)")
	}
}

// RFC 5869 Appendix A test cases 1, 2 and 3 (SHA-256).
func TestHKDFVectors(t *testing.T) {
	cases := []struct{ ikm, salt, info, okm string }{
		{
			"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
			"000102030405060708090a0b0c",
			"f0f1f2f3f4f5f6f7f8f9",
			"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
		},
		{
			"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
				"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
				"404142434445464748494a4b4c4d4e4f",
			"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f" +
				"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" +
				"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
			"b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
				"d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
				"f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
			"b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c" +
				"59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71" +
				"cc30c58179ec3e87c14c01d5c1f3434f1d87",
		},
		{
			"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
			"",
			"",
			"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
		},
	}
	for i, c := range cases {
		want := mustHex(t, c.okm)
		got := HKDF(mustHex(t, c.ikm), mustHex(t, c.salt), string(mustHex(t, c.info)), len(want))
		if !bytes.Equal(got, want) {
			t.Errorf("case %d: got %x want %x", i+1, got, want)
		}
	}
}

// Known answer test from libsodium test/default/aead_xchacha20poly1305.c and
// its .exp file (crypto_aead_xchacha20poly1305_ietf_encrypt).
func TestXChaChaKnownAnswer(t *testing.T) {
	key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex(t, "0700000040414243444546474849 4a4b4c4d4e4f50515253")
	ad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	msg := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := mustHex(t, `
		f8ebea4875044066 fc162a0604e171fe ecfb3d2042524856 3bcfd5a155dcc47b
		bda70b86e5ab9b55 002bd1274c02db35 321acd7af8b2e2d2 5015e136b7679458
		e9f43243bf719d63 9badb5feac03f80a 19a96ef10cb1d153 33a837b90946ba38
		54ee74da3f2585ef c7e1e170e17e15e5 63e77601f4f85caf a8e5877614e143e6
		8420`)
	if len(msg) != 114 || len(want) != 130 {
		t.Fatalf("vector sizes %d %d", len(msg), len(want))
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	got := aead.Seal(nil, nonce, msg, ad)
	if !bytes.Equal(got, want) {
		t.Fatalf("XChaCha20-Poly1305 KAT mismatch:\n got %x\nwant %x", got, want)
	}
	// The same primitive sits under Wrap: a blob assembled from the KAT
	// ciphertext with our class-prefixed additional data decrypts.
	ct := aead.Seal(nil, nonce, msg, authData(ClassS, "aad"))
	blob := append(append([]byte{byte(ClassS)}, nonce...), ct...)
	out, err := Unwrap(key, blob, "aad")
	if err != nil || !bytes.Equal(out, msg) {
		t.Fatalf("Unwrap of assembled blob: %v", err)
	}
	// And wrapWithNonce reproduces exactly that blob.
	w, err := wrapWithNonce(ClassS, key, nonce, msg, "aad")
	if err != nil || !bytes.Equal(w, blob) {
		t.Fatalf("wrapWithNonce differs from hand assembled blob: %v", err)
	}
}

func TestRecoveryKey(t *testing.T) {
	for i := 0; i < 50; i++ {
		rk, err := NewRecoveryKey()
		if err != nil {
			t.Fatal(err)
		}
		enc := EncodeRecoveryKey(rk)
		if len(enc) != RecoveryKeyLen {
			t.Fatalf("encoded length %d", len(enc))
		}
		if strings.Contains(enc, "-") {
			t.Fatalf("encoding contains a hyphen: %s", enc)
		}
		formatted := FormatRecoveryKey(rk)
		parts := strings.Split(formatted, "-")
		if len(parts) != 6 || len(parts[5]) != 3 {
			t.Fatalf("format = %q", formatted)
		}
		for _, p := range parts[:5] {
			if len(p) != 8 {
				t.Fatalf("group %q in %q", p, formatted)
			}
		}
		inputs := []string{
			enc,
			formatted,
			strings.ReplaceAll(formatted, "-", " "),
			"  " + strings.ReplaceAll(formatted, "-", "  ") + "\n",
			strings.ReplaceAll(formatted, "-", "\t-\t"),
			enc + "=",
		}
		for _, in := range inputs {
			got, err := DecodeRecoveryKey(in)
			if err != nil {
				t.Fatalf("decode %q: %v", in, err)
			}
			if !bytes.Equal(got, rk) {
				t.Fatalf("decode %q mismatch", in)
			}
		}
	}
	bad := []string{"", "short", strings.Repeat("A", 42), strings.Repeat("A", 44), strings.Repeat("A", 42) + "!", strings.Repeat("A", 42) + "ä"}
	for _, in := range bad {
		if _, err := DecodeRecoveryKey(in); !errors.Is(err, ErrRecoveryKey) {
			t.Errorf("decode %q err = %v", in, err)
		}
	}
	// A recovery key wraps and unwraps VK through RecoveryKEK.
	rk, _ := NewRecoveryKey()
	vk := testKey(t)
	blob, err := Wrap(RecoveryKEK(rk), vk, "veil:vault:1:recovery:v1")
	if err != nil {
		t.Fatal(err)
	}
	typed, _ := DecodeRecoveryKey(FormatRecoveryKey(rk))
	out, err := Unwrap(RecoveryKEK(typed), blob, "veil:vault:1:recovery:v1")
	if err != nil || !bytes.Equal(out, vk) {
		t.Fatalf("recovery unwrap: %v", err)
	}
}

func TestZero(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	Zero(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d not zeroed", i)
		}
	}
	Zero(nil)
}

func TestClassOf(t *testing.T) {
	for _, c := range []Class{ClassV, ClassM, ClassS} {
		got, err := ClassOf([]byte{byte(c)})
		if err != nil || got != c {
			t.Fatalf("ClassOf(%d) = %d, %v", c, got, err)
		}
	}
	if _, err := ClassOf([]byte{0x09}); !errors.Is(err, ErrFormat) {
		t.Fatalf("unknown class err = %v", err)
	}
	if _, err := ClassOf(nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("empty err = %v", err)
	}
}
