package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
)

// Pairing code rules of section 4.6.
const (
	PairingDigits = 9
	PairingTTL    = 5 * time.Minute
	// DefaultExtensionName names an ext token when the pairing request has
	// no name and the code no hint.
	DefaultExtensionName = "Browser extension"
)

// ErrPairingCode is the uniform 400 for a wrong, expired, used or burned
// pairing code.
var ErrPairingCode = &model.Error{Status: http.StatusBadRequest, Code: "invalid_code", Message: "The pairing code is wrong, expired or used up."}

// ErrPairOrigin is the 422 for POST /v1/pair without a browser extension
// Origin header; an ext token is always origin bound (section 4.6).
var ErrPairOrigin = model.Invalid(map[string]string{"origin": "pairing needs an Origin header of the form chrome-extension://<id> or moz-extension://<uuid>"})

// Extension origin schemes accepted at POST /v1/pair.
var extensionOriginPrefixes = []string{"chrome-extension://", "moz-extension://"}

// ExtensionOrigin normalizes an Origin header for an ext token and reports
// whether it names a browser extension.
func ExtensionOrigin(header string) (string, bool) {
	origin := strings.ToLower(strings.TrimSpace(header))
	for _, p := range extensionOriginPrefixes {
		if strings.HasPrefix(origin, p) && len(origin) > len(p) {
			return origin, true
		}
	}
	return "", false
}

// CreatePairing mints a 9 digit code valid for PairingTTL and returns it
// formatted xxx-xxx-xxx with its expiry. The database keeps
// HMAC-SHA256(SK, digits) only.
func (s *Service) CreatePairing(ctx context.Context, actor, nameHint string) (code string, expiresAt int64, err error) {
	q, err := s.db()
	if err != nil {
		return "", 0, err
	}
	if s.hmac == nil {
		return "", 0, errors.New("auth: pairing needs the service key")
	}
	digits, err := randomDigits(PairingDigits)
	if err != nil {
		return "", 0, err
	}
	now := s.now()
	pc := &model.PairingCode{
		ID:        ids.New(),
		CodeHMAC:  s.hmac.HMAC([]byte(digits)),
		NameHint:  truncate(strings.TrimSpace(nameHint), MaxTokenName),
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(PairingTTL).Unix(),
	}
	if err := store.InsertPairingCode(ctx, q, pc); err != nil {
		return "", 0, fmt.Errorf("auth: %w", err)
	}
	s.logEvent(ctx, actor, audit.EventPairingCreated, "pairing "+short(pc.ID))
	return FormatPairingCode(digits), pc.ExpiresAt, nil
}

// Pair redeems a code for an ext token bound to r's Origin header, which
// must name a browser extension (422 invalid otherwise). It applies the 10
// per hour per IP limit (429) and, on a code that matches no
// live row, charges one attempt to every live code so that any code is
// burned after 5 wrong guesses. The plaintext token is returned once.
func (s *Service) Pair(ctx context.Context, r *http.Request, code, name string) (string, *model.APIToken, error) {
	if s.st == nil {
		return "", nil, errors.New("auth: no store")
	}
	if s.hmac == nil {
		return "", nil, errors.New("auth: pairing needs the service key")
	}
	ip := s.ClientIP(r)
	if ok, wait := s.Limits.PairIP.Allow(ip); !ok {
		return "", nil, ratelimit.Err(wait)
	}
	origin, ok := ExtensionOrigin(r.Header.Get("Origin"))
	if !ok {
		s.logEvent(ctx, audit.ActorSystem, audit.EventPairFail, "missing or non extension origin from "+ip)
		return "", nil, ErrPairOrigin
	}
	digits, ok := NormalizePairingCode(code)
	if !ok {
		s.logEvent(ctx, audit.ActorSystem, audit.EventPairFail, "malformed code from "+ip)
		return "", nil, ErrPairingCode
	}
	want := s.hmac.HMAC([]byte(digits))
	now := s.now()
	var plain string
	var tok *model.APIToken
	wrong := false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		live, err := store.LivePairingCodes(ctx, tx, now.Unix(), ratelimit.PairCodeAttempts)
		if err != nil {
			return err
		}
		var match *model.PairingCode
		for i := range live {
			if hmac.Equal(live[i].CodeHMAC, want) {
				match = &live[i]
				break
			}
		}
		if match == nil {
			// The attempt charge must commit, so the Tx returns nil here
			// and the error is produced after it.
			wrong = true
			return store.BumpPairingAttempts(ctx, tx, now.Unix())
		}
		if err := store.UsePairingCode(ctx, tx, match.ID, now.Unix()); err != nil {
			return err
		}
		tokenName := strings.TrimSpace(name)
		if tokenName == "" {
			tokenName = match.NameHint
		}
		if tokenName == "" {
			tokenName = DefaultExtensionName
		}
		p, prefix, err := generateToken()
		if err != nil {
			return err
		}
		tok = &model.APIToken{
			ID:        ids.New(),
			Name:      truncate(tokenName, MaxTokenName),
			Prefix:    prefix,
			TokenHash: hashToken(p),
			Scope:     model.ScopeExt,
			Origin:    origin,
			CreatedAt: now.Unix(),
		}
		if err := store.InsertToken(ctx, tx, tok); err != nil {
			return err
		}
		plain = p
		return nil
	})
	if err != nil {
		return "", nil, fmt.Errorf("auth: pair: %w", err)
	}
	if wrong {
		s.logEvent(ctx, audit.ActorSystem, audit.EventPairFail, "wrong code from "+ip)
		return "", nil, ErrPairingCode
	}
	s.logEvent(ctx, "token:"+tok.Prefix, audit.EventPairOK, fmt.Sprintf("paired %q from %s", tok.Name, ip))
	return plain, tok, nil
}

// FormatPairingCode renders 9 digits as xxx-xxx-xxx.
func FormatPairingCode(digits string) string {
	if len(digits) != PairingDigits {
		return digits
	}
	return digits[0:3] + "-" + digits[3:6] + "-" + digits[6:9]
}

// NormalizePairingCode strips spaces and hyphens and reports whether what
// remains is exactly 9 digits.
func NormalizePairingCode(code string) (string, bool) {
	var b strings.Builder
	for _, c := range code {
		switch {
		case c >= '0' && c <= '9':
			b.WriteRune(c)
		case c == '-' || c == ' ':
		default:
			return "", false
		}
	}
	if b.Len() != PairingDigits {
		return "", false
	}
	return b.String(), true
}

func randomDigits(n int) (string, error) {
	var b strings.Builder
	for i := 0; i < n; i++ {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", fmt.Errorf("auth: random digits: %w", err)
		}
		b.WriteByte(byte('0' + d.Int64()))
	}
	return b.String(), nil
}
