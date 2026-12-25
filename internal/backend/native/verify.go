package native

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Destination verification code flow (section 6, POST /v1/destinations and
// /verify; section 4.6: codes are stored as HMAC-SHA256(SK, code) and
// checked under their attempt limit only). Cloudflare backends verify
// through Cloudflare's own mail instead; this flow is veil's proof for
// native domains and for any destination when no Cloudflare token exists.

// Code flow limits.
const (
	CodeDigits   = 6
	CodeTTL      = 15 * time.Minute
	CodeAttempts = 5
)

// Error codes returned by CheckCode (HTTP 422 with field "code", or 409).
var (
	// ErrCodeInvalid is the generic wrong code answer; the message carries
	// the remaining attempts.
	ErrCodeInvalid = model.Errorf(422, "code_invalid", "The code is not correct.")
	// ErrCodeExpired means the code aged out; the caller should offer resend.
	ErrCodeExpired = model.Errorf(409, "code_expired", "The code has expired. Request a new one.")
	// ErrCodeBurned means five attempts were used; a new code is required.
	ErrCodeBurned = model.Errorf(409, "code_burned", "Too many attempts. Request a new code.")
	// ErrNoCode means no code is pending for the destination.
	ErrNoCode = model.Errorf(409, "code_missing", "No code is pending. Request a new one.")
	// ErrAlreadyVerified is returned when verifying a verified destination.
	ErrAlreadyVerified = model.Conflict("already_verified", "This destination is already verified.")
)

// Hasher is the keyed hash of the vault (vault.HMAC).
type Hasher interface {
	HMAC(data []byte) []byte
}

// Verifier issues and checks destination codes.
type Verifier struct {
	Hash Hasher
	// Now is overridable for tests.
	Now func() time.Time
}

// NewVerifier returns a verifier over the vault's keyed hash.
func NewVerifier(h Hasher) *Verifier {
	return &Verifier{Hash: h, Now: time.Now}
}

// NewCode returns a random 6 digit code, zero padded.
func NewCode() (string, error) {
	max := big.NewInt(1)
	for i := 0; i < CodeDigits; i++ {
		max.Mul(max, big.NewInt(10))
	}
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", fmt.Errorf("native: verification code: %w", err)
	}
	return fmt.Sprintf("%0*d", CodeDigits, n), nil
}

// Issue creates a new code for the destination, stores its HMAC with a
// CodeTTL expiry and resets the attempt counter. It returns the plaintext
// code for the caller to mail (or text, R2). The 3 sends per hour limit is
// the caller's (ratelimit) responsibility.
func (v *Verifier) Issue(ctx context.Context, q store.Querier, destID string) (code string, expiresAt int64, err error) {
	code, err = NewCode()
	if err != nil {
		return "", 0, err
	}
	expiresAt = v.Now().Add(CodeTTL).Unix()
	if err := store.SetDestinationVerifyCode(ctx, q, destID, v.Hash.HMAC([]byte(code)), expiresAt); err != nil {
		return "", 0, err
	}
	return code, expiresAt, nil
}

// Check compares code with the pending code of dest. On success the
// destination is marked verified (verified_at = now) and nil is returned.
// Wrong codes increment the attempt counter and burn the code at
// CodeAttempts. Returned *model.Error values map straight to HTTP.
func (v *Verifier) Check(ctx context.Context, q store.Querier, dest *model.Destination, code string) error {
	if dest == nil {
		return sql.ErrNoRows
	}
	if dest.VerifiedAt != 0 {
		return ErrAlreadyVerified
	}
	if len(dest.VerifyCodeHMAC) == 0 {
		if dest.VerifyAttempts >= CodeAttempts {
			return ErrCodeBurned
		}
		return ErrNoCode
	}
	now := v.Now().Unix()
	if dest.VerifyExpiresAt != 0 && dest.VerifyExpiresAt < now {
		return ErrCodeExpired
	}
	code = strings.TrimSpace(code)
	if len(code) == CodeDigits && hmac.Equal(v.Hash.HMAC([]byte(code)), dest.VerifyCodeHMAC) {
		if err := store.MarkDestinationVerified(ctx, q, dest.ID, now, false); err != nil {
			return err
		}
		dest.VerifiedAt = now
		dest.VerifyCodeHMAC = nil
		dest.VerifyExpiresAt = 0
		return nil
	}
	n, err := store.IncDestinationVerifyAttempts(ctx, q, dest.ID, CodeAttempts)
	if err != nil {
		return err
	}
	dest.VerifyAttempts = n
	if n >= CodeAttempts {
		dest.VerifyCodeHMAC = nil
		dest.VerifyExpiresAt = 0
		return ErrCodeBurned
	}
	e := *ErrCodeInvalid
	e.Message = fmt.Sprintf("The code is not correct. %d attempts left.", CodeAttempts-n)
	e.Fields = map[string]string{"code": "incorrect"}
	return &e
}

// IsCodeError reports whether err is one of the code flow errors.
func IsCodeError(err error) bool {
	return errors.Is(err, ErrCodeInvalid) || errors.Is(err, ErrCodeExpired) || errors.Is(err, ErrCodeBurned) ||
		errors.Is(err, ErrNoCode) || errors.Is(err, ErrAlreadyVerified)
}

// VerifyMessage builds the plain text verification mail (RFC 5322, CRLF)
// the caller hands to the outbox with kind "verify". from is the sending
// address (an address at one of the user's domains), to the destination.
func VerifyMessage(from, to, code string, now time.Time, messageID string) []byte {
	var b strings.Builder
	w := func(s string) { b.WriteString(s); b.WriteString("\r\n") }
	w("From: veil <" + sanitize(from) + ">")
	w("To: <" + sanitize(to) + ">")
	w("Subject: Your veil verification code is " + sanitize(code))
	w("Date: " + now.UTC().Format(time.RFC1123Z))
	if messageID != "" {
		w("Message-ID: <" + sanitize(messageID) + ">")
	}
	w("MIME-Version: 1.0")
	w("Content-Type: text/plain; charset=utf-8")
	w("Content-Transfer-Encoding: 8bit")
	w("Auto-Submitted: auto-generated")
	w("")
	w("Someone asked veil to forward alias mail to this address.")
	w("")
	w("Your verification code: " + sanitize(code))
	w("")
	w(fmt.Sprintf("It is valid for %d minutes. If you did not request this, ignore this message.", int(CodeTTL/time.Minute)))
	return []byte(b.String())
}

// sanitize strips CR and LF from header values (section 2, A9).
func sanitize(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}
