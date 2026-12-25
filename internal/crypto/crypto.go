// Package crypto implements section 4 of docs/SPEC.md: the Argon2id and HKDF
// key derivation, the three blob classes (V, M, S), XChaCha20-Poly1305
// wrapping, X25519 sealing to the mailbox key, the recovery key encoding and
// key zeroing. Nothing else in veil touches a primitive directly.
//
// Primitives: golang.org/x/crypto/argon2, stdlib crypto/hkdf (SHA-256),
// golang.org/x/crypto/chacha20poly1305 (XChaCha, 24 byte nonce), stdlib
// crypto/ecdh X25519, crypto/rand.
//
// Blob format (section 4.2):
//
//	byte 0        class: 0x01 = V (XChaCha20-Poly1305 under RecordKey)
//	                     0x02 = M (ephemeral X25519 pub (32) || nonce (24) || ct+tag)
//	                     0x03 = S (XChaCha20-Poly1305 under SK)
//	bytes 1..24   nonce (V and S)
//	rest          ciphertext || 16 byte tag
//
// The additional data passed to the AEAD is the class byte followed by the
// AAD string of AAD(table, id, col), so a blob cannot be relabelled to another
// class, row or column without failing authentication.
package crypto

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Class is the first byte of every encrypted blob.
type Class byte

// Blob classes.
const (
	ClassV Class = 0x01 // vault key class, readable only while unlocked
	ClassM Class = 0x02 // mailbox class, sealed to the X25519 mailbox key
	ClassS Class = 0x03 // service key class, readable while locked
)

// Sizes used throughout.
const (
	KeySize   = chacha20poly1305.KeySize    // 32
	NonceSize = chacha20poly1305.NonceSizeX // 24
	TagSize   = chacha20poly1305.Overhead   // 16
	SaltSize  = 16                          // kdf_salt
	PubSize   = 32                          // X25519 public key
)

// Argon2id bounds enforced on write. The floor is section 4.1; the ceiling
// (1 GiB, 10 passes) matches the setup benchmark and keeps a typo or a
// client bug from storing parameters that no host could derive again at
// unlock. Recover reuses the stored parameters, so an out of range value
// would otherwise leave the vault unopenable.
const (
	MinMemKiB uint32 = 19456
	MaxMemKiB uint32 = 1 << 20
	MinTime   uint32 = 2
	MaxTime   uint32 = 10
	MaxPar    uint32 = 255
)

// HKDF info strings (section 4.1 and 4.2).
const (
	InfoKEK      = "veil/kek/v1"
	InfoRecovery = "veil/recovery/v1"
	InfoRecords  = "veil/records/v1"
	InfoSeal     = "veil/seal/v1"
)

// Errors. ErrTamper is returned for every authentication failure, whatever the
// cause (wrong key, wrong AAD, flipped bit), so callers never learn which.
var (
	ErrTamper  = errors.New("crypto: authentication failed")
	ErrFormat  = errors.New("crypto: malformed blob")
	ErrClass   = errors.New("crypto: unexpected blob class")
	ErrKeySize = errors.New("crypto: key must be 32 bytes")
	ErrParams  = errors.New("crypto: argon2 parameters out of range")
)

// Params are the Argon2id parameters stored in the vault row.
type Params struct {
	MemKiB uint32
	Time   uint32
	Par    uint32
}

// DefaultParams are used by veil init unless the user asks otherwise.
var DefaultParams = Params{MemKiB: 65536, Time: 3, Par: 1}

// Validate enforces the floor of section 4.1 (mem_kib >= 19456, time >= 2),
// the ceiling (mem_kib <= 1048576, time <= 10), 1 <= par <= 255 and memory
// at least 8 KiB per lane (an Argon2 rule).
func (p Params) Validate() error {
	if p.MemKiB < MinMemKiB || p.MemKiB > MaxMemKiB || p.Time < MinTime || p.Time > MaxTime ||
		p.Par < 1 || p.Par > MaxPar || p.MemKiB < 8*p.Par {
		return fmt.Errorf("%w: mem_kib=%d time=%d par=%d (need %d <= mem_kib <= %d, %d <= time <= %d, 1 <= par <= %d)",
			ErrParams, p.MemKiB, p.Time, p.Par, MinMemKiB, MaxMemKiB, MinTime, MaxTime, MaxPar)
	}
	return nil
}

// withDefaults fills zero fields from DefaultParams so DeriveKEK never hands
// Argon2 a zero that would make it panic. It does not enforce the floor; that
// is Validate's job and is applied by the writer.
func (p Params) withDefaults() Params {
	if p.MemKiB == 0 {
		p.MemKiB = DefaultParams.MemKiB
	}
	if p.Time == 0 {
		p.Time = DefaultParams.Time
	}
	if p.Par == 0 || p.Par > MaxPar {
		p.Par = DefaultParams.Par
	}
	return p
}

// HKDF is HKDF-SHA256 (RFC 5869) with the given salt and info, returning n
// bytes. It panics only on an impossible length request, which is a
// programming error.
func HKDF(ikm, salt []byte, info string, n int) []byte {
	out, err := hkdf.Key(sha256.New, ikm, salt, info, n)
	if err != nil {
		panic(fmt.Sprintf("crypto: hkdf: %v", err))
	}
	return out
}

// DeriveKEK derives the key encryption key from the master password:
//
//	KEK = HKDF-SHA256(ikm = Argon2id(password, salt, mem, time, par, 32), salt = salt, info = "veil/kek/v1", 32)
//
// Zero fields in p fall back to DefaultParams. The intermediate Argon2 output
// is zeroed before returning.
func DeriveKEK(password, salt []byte, p Params) []byte {
	p = p.withDefaults()
	ikm := argon2.IDKey(password, salt, p.Time, p.MemKiB, uint8(p.Par), KeySize)
	kek := HKDF(ikm, salt, InfoKEK, KeySize)
	Zero(ikm)
	return kek
}

// RecordKey derives the key for V class rows from the vault key:
// HKDF-SHA256(VK, salt = nil, info = "veil/records/v1", 32).
func RecordKey(vk []byte) []byte {
	return HKDF(vk, nil, InfoRecords, KeySize)
}

// RecoveryKEK derives the key that wraps VK for recovery:
// HKDF-SHA256(RK, salt = nil, info = "veil/recovery/v1", 32).
func RecoveryKEK(rk []byte) []byte {
	return HKDF(rk, nil, InfoRecovery, KeySize)
}

// AAD builds the additional data string that binds a blob to its table, row
// and column: "veil:" + table + ":" + id + ":" + col + ":v1".
func AAD(table, id, col string) string {
	return "veil:" + table + ":" + id + ":" + col + ":v1"
}

// NewKey returns 32 random bytes (VK, SK, DK).
func NewKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("crypto: random key: %w", err)
	}
	return k, nil
}

// NewSalt returns a 16 byte random kdf_salt.
func NewSalt() ([]byte, error) {
	s := make([]byte, SaltSize)
	if _, err := rand.Read(s); err != nil {
		return nil, fmt.Errorf("crypto: random salt: %w", err)
	}
	return s, nil
}

// authData prefixes the AAD string with the class byte.
func authData(class Class, aad string) []byte {
	b := make([]byte, 0, 1+len(aad))
	b = append(b, byte(class))
	return append(b, aad...)
}

// ClassOf returns the class byte of a blob, or ErrFormat for an empty or
// unknown one.
func ClassOf(blob []byte) (Class, error) {
	if len(blob) == 0 {
		return 0, ErrFormat
	}
	switch c := Class(blob[0]); c {
	case ClassV, ClassM, ClassS:
		return c, nil
	default:
		return 0, fmt.Errorf("%w: class byte 0x%02x", ErrFormat, blob[0])
	}
}

// WrapClass encrypts pt under key with XChaCha20-Poly1305 and a random nonce,
// producing a V or S class blob. ClassM is refused; use Seal.
func WrapClass(class Class, key, pt []byte, aad string) ([]byte, error) {
	if class != ClassV && class != ClassS {
		return nil, ErrClass
	}
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: nonce: %w", err)
	}
	return wrapWithNonce(class, key, nonce, pt, aad)
}

func wrapWithNonce(class Class, key, nonce, pt []byte, aad string) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	out := make([]byte, 1+NonceSize, 1+NonceSize+len(pt)+TagSize)
	out[0] = byte(class)
	copy(out[1:], nonce)
	return aead.Seal(out, nonce, pt, authData(class, aad)), nil
}

// Wrap is WrapClass with ClassV. It is used for V class rows under RecordKey
// and for the vk_wrapped family of columns under KEK, RecoveryKEK and DK.
func Wrap(key, pt []byte, aad string) ([]byte, error) {
	return WrapClass(ClassV, key, pt, aad)
}

// Unwrap decrypts a V or S class blob produced by Wrap or WrapClass. A tag
// failure of any kind returns ErrTamper.
func Unwrap(key, blob []byte, aad string) ([]byte, error) {
	class, err := ClassOf(blob)
	if err != nil {
		return nil, err
	}
	if class == ClassM {
		return nil, ErrClass
	}
	return unwrap(class, key, blob, aad)
}

// UnwrapClass is Unwrap that also requires the blob to carry exactly class.
func UnwrapClass(class Class, key, blob []byte, aad string) ([]byte, error) {
	if class != ClassV && class != ClassS {
		return nil, ErrClass
	}
	got, err := ClassOf(blob)
	if err != nil {
		return nil, err
	}
	if got != class {
		return nil, ErrClass
	}
	return unwrap(class, key, blob, aad)
}

func unwrap(class Class, key, blob []byte, aad string) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if len(blob) < 1+NonceSize+TagSize {
		return nil, ErrFormat
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	pt, err := aead.Open(nil, blob[1:1+NonceSize], blob[1+NonceSize:], authData(class, aad))
	if err != nil {
		return nil, ErrTamper
	}
	return pt, nil
}

// GenerateMailboxKey creates the X25519 mailbox keypair of veil init. pub is
// stored plaintext in vault.mailbox_pub, priv is wrapped V class into
// vault.mailbox_priv_enc.
func GenerateMailboxKey() (pub, priv []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: x25519 keygen: %w", err)
	}
	return k.PublicKey().Bytes(), k.Bytes(), nil
}

// Seal produces an M class blob readable only with the mailbox private key:
//
//	shared = X25519(eph_priv, pub)
//	key    = HKDF-SHA256(shared, salt = eph_pub || pub, info = "veil/seal/v1", 32)
//	blob   = 0x02 || eph_pub || nonce || XChaCha20-Poly1305(key, nonce, pt, aad)
func Seal(pub, pt []byte, aad string) ([]byte, error) {
	curve := ecdh.X25519()
	mailboxPub, err := curve.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: mailbox public key: %w", err)
	}
	ephPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: ephemeral key: %w", err)
	}
	shared, err := ephPriv.ECDH(mailboxPub)
	if err != nil {
		return nil, fmt.Errorf("crypto: x25519: %w", err)
	}
	defer Zero(shared)
	ephPub := ephPriv.PublicKey().Bytes()
	key := sealKey(shared, ephPub, pub)
	defer Zero(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: nonce: %w", err)
	}
	out := make([]byte, 1+PubSize+NonceSize, 1+PubSize+NonceSize+len(pt)+TagSize)
	out[0] = byte(ClassM)
	copy(out[1:], ephPub)
	copy(out[1+PubSize:], nonce)
	return aead.Seal(out, nonce, pt, authData(ClassM, aad)), nil
}

// Open decrypts an M class blob with the 32 byte mailbox private key.
func Open(priv, blob []byte, aad string) ([]byte, error) {
	class, err := ClassOf(blob)
	if err != nil {
		return nil, err
	}
	if class != ClassM {
		return nil, ErrClass
	}
	if len(blob) < 1+PubSize+NonceSize+TagSize {
		return nil, ErrFormat
	}
	curve := ecdh.X25519()
	sk, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("crypto: mailbox private key: %w", err)
	}
	ephPub, err := curve.NewPublicKey(blob[1 : 1+PubSize])
	if err != nil {
		return nil, ErrTamper
	}
	shared, err := sk.ECDH(ephPub)
	if err != nil {
		return nil, ErrTamper
	}
	defer Zero(shared)
	key := sealKey(shared, ephPub.Bytes(), sk.PublicKey().Bytes())
	defer Zero(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	nonce := blob[1+PubSize : 1+PubSize+NonceSize]
	pt, err := aead.Open(nil, nonce, blob[1+PubSize+NonceSize:], authData(ClassM, aad))
	if err != nil {
		return nil, ErrTamper
	}
	return pt, nil
}

func sealKey(shared, ephPub, mailboxPub []byte) []byte {
	salt := make([]byte, 0, len(ephPub)+len(mailboxPub))
	salt = append(salt, ephPub...)
	salt = append(salt, mailboxPub...)
	return HKDF(shared, salt, InfoSeal, KeySize)
}

// Zero overwrites b with zeros. Go cannot promise no copy survives, but every
// key veil holds goes through here when it is dropped.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
