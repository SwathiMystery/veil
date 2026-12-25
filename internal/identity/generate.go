package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/gen"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/totp"
)

// Generate regenerates one field of an identity and returns the new
// plaintext. "username" and "password" (options as PasswordOptions JSON,
// defaults from settings when absent) are stored here, with the old
// password pushed onto the history. "email" returns ErrAliasField: the
// handler burns the old alias and creates a new one through the alias
// service.
func (s *Service) Generate(ctx context.Context, id string, req model.GenerateRequest) (string, error) {
	var value string
	switch req.Field {
	case WantEmail:
		return "", ErrAliasField
	case WantUsername:
		value = gen.Username()
	case WantPassword:
		var opts *model.PasswordOptions
		if len(req.Options) > 0 && string(req.Options) != "null" {
			var o model.PasswordOptions
			if err := json.Unmarshal(req.Options, &o); err != nil {
				return "", model.Invalid(map[string]string{"options": "must be a password options object"})
			}
			opts = &o
		}
		var err error
		value, err = gen.Password(s.passwordOptions(ctx, opts))
		if err != nil {
			return "", invalidOptions(err)
		}
	default:
		return "", model.Invalid(map[string]string{"field": "must be email, username or password"})
	}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		it, p, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		if req.Field == WantUsername {
			p.username = value
		} else {
			p.pushHistory(s.now())
			p.password = value
		}
		return s.save(ctx, tx, it, p)
	})
	if err != nil {
		return "", err
	}
	return value, nil
}

// GeneratePassword is POST /v1/generate/password: nothing is stored.
func (s *Service) GeneratePassword(opts model.PasswordOptions) (string, error) {
	v, err := gen.Password(opts)
	if err != nil {
		return "", invalidOptions(err)
	}
	return v, nil
}

// GenerateUsername is POST /v1/generate/username: nothing is stored.
func (s *Service) GenerateUsername() (string, error) {
	return gen.Username(), nil
}

// Fill returns what the extension types into a login form: username, the
// alias address (empty when the identity has no live alias), password and
// the current TOTP code. It counts as a secret use for the idle timer; the
// audit event is the handler's.
func (s *Service) Fill(ctx context.Context, id string) (*model.FillView, error) {
	var out model.FillView
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		_, p, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		ref, err := store.IdentityAliasRef(ctx, tx, id)
		if err != nil {
			return err
		}
		out.Username, out.Password = p.username, p.password
		if ref != nil && ref.Status != model.AliasDeleted {
			out.Email = ref.Address
		}
		if p.totpURI != "" {
			k, err := totp.ParseURI(p.totpURI)
			if err == nil {
				code, left := k.Now(time.Now())
				out.TOTP = &model.TOTPCode{Code: code, SecondsLeft: left}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.v.Touch()
	return &out, nil
}

// TOTPCode returns the current code of the identity's TOTP secret, or 404
// totp when none is enrolled.
func (s *Service) TOTPCode(ctx context.Context, id string) (*model.TOTPCode, error) {
	_, p, err := s.load(ctx, s.st.DB, id)
	if err != nil {
		return nil, err
	}
	if p.totpURI == "" {
		return nil, model.NotFound("totp")
	}
	k, err := totp.ParseURI(p.totpURI)
	if err != nil {
		return nil, fmt.Errorf("identity %s: stored totp: %w", id, err)
	}
	s.v.Touch()
	return codeOf(k), nil
}

func codeOf(k *totp.Key) *model.TOTPCode {
	code, left := k.Now(time.Now())
	return &model.TOTPCode{Code: code, SecondsLeft: left, Period: k.Period, Digits: k.Digits}
}

// SetTOTP enrolls a secret from an otpauth URI or from a base32 secret with
// optional issuer, digits, period and algorithm. The stored form is always
// a normalized otpauth URI. It returns the current code so the user can
// compare it with the enrolling site.
func (s *Service) SetTOTP(ctx context.Context, id string, req model.TOTPSet) (*model.TOTPCode, error) {
	var k *totp.Key
	var err error
	switch {
	case strings.TrimSpace(req.OTPAuthURI) != "":
		k, err = totp.ParseURI(req.OTPAuthURI)
		if err != nil {
			return nil, model.Invalid(map[string]string{"otpauth_uri": totpMessage(err)})
		}
	case strings.TrimSpace(req.Secret) != "":
		k, err = totp.New(req.Secret, req.Issuer, "", req.Digits, req.Period, req.Algorithm)
		if err != nil {
			return nil, model.Invalid(map[string]string{"secret": totpMessage(err)})
		}
	default:
		return nil, model.Invalid(map[string]string{"secret": "otpauth_uri or secret is required"})
	}
	uri := k.URI()
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		it, p, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		p.totpURI = uri
		return s.save(ctx, tx, it, p)
	})
	if err != nil {
		return nil, err
	}
	return codeOf(k), nil
}

func totpMessage(err error) string {
	msg := strings.TrimPrefix(err.Error(), "totp: ")
	if errors.Is(err, totp.ErrSecret) {
		return "not a base32 secret"
	}
	return msg
}

// ClearTOTP removes the enrolled secret.
func (s *Service) ClearTOTP(ctx context.Context, id string) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		it, p, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		if p.totpURI == "" {
			return nil
		}
		p.totpURI = ""
		return s.save(ctx, tx, it, p)
	})
}

// History returns the replaced passwords, newest first.
func (s *Service) History(ctx context.Context, id string) ([]model.PasswordHistoryEntry, error) {
	_, p, err := s.load(ctx, s.st.DB, id)
	if err != nil {
		return nil, err
	}
	out := make([]model.PasswordHistoryEntry, 0, len(p.history))
	for _, h := range p.history {
		out = append(out, model.PasswordHistoryEntry{Password: h.P, ReplacedAt: h.ReplacedAt})
	}
	return out, nil
}
