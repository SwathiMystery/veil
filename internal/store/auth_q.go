package store

// Queries for the session, api_token, pairing_code and rate_counter tables
// (auth step). Every function takes a Querier so it runs inside or outside a
// transaction. Nullable columns follow the model convention: 0 and "" mean
// SQL NULL.

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

// Sessions.

// InsertSession stores a new session row.
func InsertSession(ctx context.Context, q Querier, s *model.Session) error {
	_, err := q.ExecContext(ctx, `INSERT INTO session (id, token_hash, created_at, last_seen_at, expires_at, ip, user_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.TokenHash, s.CreatedAt, s.LastSeenAt, s.ExpiresAt, NullString(s.IP), NullString(s.UserAgent))
	if err != nil {
		return fmt.Errorf("store: insert session: %w", err)
	}
	return nil
}

func scanSession(row interface{ Scan(dest ...any) error }) (*model.Session, error) {
	var s model.Session
	var ip, ua sql.NullString
	if err := row.Scan(&s.ID, &s.TokenHash, &s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt, &ip, &ua); err != nil {
		return nil, err
	}
	s.IP, s.UserAgent = Str(ip), Str(ua)
	return &s, nil
}

const sessionCols = `id, token_hash, created_at, last_seen_at, expires_at, ip, user_agent`

// SessionByHash finds a session by sha256(token); sql.ErrNoRows when absent.
func SessionByHash(ctx context.Context, q Querier, hash []byte) (*model.Session, error) {
	s, err := scanSession(q.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM session WHERE token_hash = ?`, hash))
	if err != nil {
		return nil, fmt.Errorf("store: session by hash: %w", err)
	}
	return s, nil
}

// SessionByID finds a session by id; sql.ErrNoRows when absent.
func SessionByID(ctx context.Context, q Querier, id string) (*model.Session, error) {
	s, err := scanSession(q.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM session WHERE id = ?`, id))
	if err != nil {
		return nil, fmt.Errorf("store: session by id: %w", err)
	}
	return s, nil
}

// ListSessions returns every session ordered by last_seen_at descending.
func ListSessions(ctx context.Context, q Querier) ([]model.Session, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+sessionCols+` FROM session ORDER BY last_seen_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	defer rows.Close()
	var out []model.Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list sessions: %w", err)
		}
		out = append(out, *s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	return out, nil
}

// TouchSession sets last_seen_at.
func TouchSession(ctx context.Context, q Querier, id string, at int64) error {
	if _, err := q.ExecContext(ctx, `UPDATE session SET last_seen_at = ? WHERE id = ?`, at, id); err != nil {
		return fmt.Errorf("store: touch session: %w", err)
	}
	return nil
}

// DeleteSession removes one session and reports whether it existed.
func DeleteSession(ctx context.Context, q Querier, id string) (bool, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM session WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("store: delete session: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteAllSessions removes every session (vault recovery, password change).
func DeleteAllSessions(ctx context.Context, q Querier) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM session`); err != nil {
		return fmt.Errorf("store: delete sessions: %w", err)
	}
	return nil
}

// DeleteExpiredSessions removes sessions past their absolute expiry or idle
// since before idleCutoff. It returns the number removed.
func DeleteExpiredSessions(ctx context.Context, q Querier, now, idleCutoff int64) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM session WHERE expires_at <= ? OR last_seen_at < ?`, now, idleCutoff)
	if err != nil {
		return 0, fmt.Errorf("store: expire sessions: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// API tokens.

const tokenCols = `id, name, prefix, token_hash, scope, origin, created_at, last_used_at, expires_at, revoked_at`

func scanToken(row interface{ Scan(dest ...any) error }) (*model.APIToken, error) {
	var t model.APIToken
	var origin sql.NullString
	var lastUsed, expires, revoked sql.NullInt64
	if err := row.Scan(&t.ID, &t.Name, &t.Prefix, &t.TokenHash, &t.Scope, &origin, &t.CreatedAt, &lastUsed, &expires, &revoked); err != nil {
		return nil, err
	}
	t.Origin = Str(origin)
	t.LastUsedAt, t.ExpiresAt, t.RevokedAt = Int(lastUsed), Int(expires), Int(revoked)
	return &t, nil
}

// InsertToken stores a new api_token row.
func InsertToken(ctx context.Context, q Querier, t *model.APIToken) error {
	_, err := q.ExecContext(ctx, `INSERT INTO api_token (id, name, prefix, token_hash, scope, origin, created_at, last_used_at, expires_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.Name, t.Prefix, t.TokenHash, t.Scope, NullString(t.Origin), t.CreatedAt, NullInt(t.LastUsedAt), NullInt(t.ExpiresAt), NullInt(t.RevokedAt))
	if err != nil {
		return fmt.Errorf("store: insert token: %w", err)
	}
	return nil
}

// TokenByPrefix finds a token by its 8 character prefix; sql.ErrNoRows when
// absent. Revoked and expired tokens are returned too so the caller can
// tell them apart from unknown ones.
func TokenByPrefix(ctx context.Context, q Querier, prefix string) (*model.APIToken, error) {
	t, err := scanToken(q.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_token WHERE prefix = ?`, prefix))
	if err != nil {
		return nil, fmt.Errorf("store: token by prefix: %w", err)
	}
	return t, nil
}

// TokenByID finds a token by id; sql.ErrNoRows when absent.
func TokenByID(ctx context.Context, q Querier, id string) (*model.APIToken, error) {
	t, err := scanToken(q.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_token WHERE id = ?`, id))
	if err != nil {
		return nil, fmt.Errorf("store: token by id: %w", err)
	}
	return t, nil
}

// ListTokens returns the tokens that are not revoked, newest first. With
// includeRevoked it returns every token.
func ListTokens(ctx context.Context, q Querier, includeRevoked bool) ([]model.APIToken, error) {
	query := `SELECT ` + tokenCols + ` FROM api_token`
	if !includeRevoked {
		query += ` WHERE revoked_at IS NULL`
	}
	query += ` ORDER BY created_at DESC, id`
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("store: list tokens: %w", err)
	}
	defer rows.Close()
	var out []model.APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list tokens: %w", err)
		}
		out = append(out, *t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list tokens: %w", err)
	}
	return out, nil
}

// TouchToken sets last_used_at.
func TouchToken(ctx context.Context, q Querier, id string, at int64) error {
	if _, err := q.ExecContext(ctx, `UPDATE api_token SET last_used_at = ? WHERE id = ?`, at, id); err != nil {
		return fmt.Errorf("store: touch token: %w", err)
	}
	return nil
}

// RevokeToken sets revoked_at on a live token and reports whether a row
// changed (false when unknown or already revoked).
func RevokeToken(ctx context.Context, q Querier, id string, at int64) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE api_token SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, at, id)
	if err != nil {
		return false, fmt.Errorf("store: revoke token: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RevokeAllTokens sets revoked_at on every live api_token row (recovery:
// the old master password is presumed lost, so every token minted under it
// is cut). It returns how many rows it touched.
func RevokeAllTokens(ctx context.Context, q Querier, at int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE api_token SET revoked_at = ? WHERE revoked_at IS NULL`, at)
	if err != nil {
		return 0, fmt.Errorf("store: revoke all tokens: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// Pairing codes.

const pairingCols = `id, code_hmac, name_hint, created_at, expires_at, attempts, used_at`

func scanPairing(row interface{ Scan(dest ...any) error }) (*model.PairingCode, error) {
	var p model.PairingCode
	var hint sql.NullString
	var used sql.NullInt64
	if err := row.Scan(&p.ID, &p.CodeHMAC, &hint, &p.CreatedAt, &p.ExpiresAt, &p.Attempts, &used); err != nil {
		return nil, err
	}
	p.NameHint, p.UsedAt = Str(hint), Int(used)
	return &p, nil
}

// InsertPairingCode stores a new pairing code.
func InsertPairingCode(ctx context.Context, q Querier, p *model.PairingCode) error {
	_, err := q.ExecContext(ctx, `INSERT INTO pairing_code (id, code_hmac, name_hint, created_at, expires_at, attempts, used_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.CodeHMAC, NullString(p.NameHint), p.CreatedAt, p.ExpiresAt, p.Attempts, NullInt(p.UsedAt))
	if err != nil {
		return fmt.Errorf("store: insert pairing code: %w", err)
	}
	return nil
}

// LivePairingCodes returns the codes that are unused, unexpired at now and
// under maxAttempts, oldest first.
func LivePairingCodes(ctx context.Context, q Querier, now int64, maxAttempts int64) ([]model.PairingCode, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+pairingCols+` FROM pairing_code
		WHERE used_at IS NULL AND expires_at > ? AND attempts < ? ORDER BY created_at, id`, now, maxAttempts)
	if err != nil {
		return nil, fmt.Errorf("store: live pairing codes: %w", err)
	}
	defer rows.Close()
	var out []model.PairingCode
	for rows.Next() {
		p, err := scanPairing(rows)
		if err != nil {
			return nil, fmt.Errorf("store: live pairing codes: %w", err)
		}
		out = append(out, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: live pairing codes: %w", err)
	}
	return out, nil
}

// PairingCodeByID returns one code; sql.ErrNoRows when absent.
func PairingCodeByID(ctx context.Context, q Querier, id string) (*model.PairingCode, error) {
	p, err := scanPairing(q.QueryRowContext(ctx, `SELECT `+pairingCols+` FROM pairing_code WHERE id = ?`, id))
	if err != nil {
		return nil, fmt.Errorf("store: pairing code by id: %w", err)
	}
	return p, nil
}

// BumpPairingAttempts adds one failed attempt to every live code.
func BumpPairingAttempts(ctx context.Context, q Querier, now int64) error {
	if _, err := q.ExecContext(ctx, `UPDATE pairing_code SET attempts = attempts + 1 WHERE used_at IS NULL AND expires_at > ?`, now); err != nil {
		return fmt.Errorf("store: bump pairing attempts: %w", err)
	}
	return nil
}

// UsePairingCode marks a code used.
func UsePairingCode(ctx context.Context, q Querier, id string, at int64) error {
	if _, err := q.ExecContext(ctx, `UPDATE pairing_code SET used_at = ? WHERE id = ?`, at, id); err != nil {
		return fmt.Errorf("store: use pairing code: %w", err)
	}
	return nil
}

// DeleteDeadPairingCodes removes used, expired and burned codes.
func DeleteDeadPairingCodes(ctx context.Context, q Querier, now int64, maxAttempts int64) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM pairing_code WHERE used_at IS NOT NULL OR expires_at <= ? OR attempts >= ?`, now, maxAttempts)
	if err != nil {
		return 0, fmt.Errorf("store: delete pairing codes: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// Rate counters.

// RateCounterGet returns the count for (key, windowStart), 0 when absent.
func RateCounterGet(ctx context.Context, q Querier, key string, windowStart int64) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT count FROM rate_counter WHERE key = ? AND window_start = ?`, key, windowStart).Scan(&n)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("store: rate counter get: %w", err)
	}
	return n, nil
}

// RateCounterIncr adds one to (key, windowStart), creating the row.
func RateCounterIncr(ctx context.Context, q Querier, key string, windowStart int64) error {
	_, err := q.ExecContext(ctx, `INSERT INTO rate_counter (key, window_start, count) VALUES (?, ?, 1)
		ON CONFLICT (key, window_start) DO UPDATE SET count = count + 1`, key, windowStart)
	if err != nil {
		return fmt.Errorf("store: rate counter incr: %w", err)
	}
	return nil
}

// RateCounterPrune deletes the buckets of key older than keepFrom.
func RateCounterPrune(ctx context.Context, q Querier, key string, keepFrom int64) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM rate_counter WHERE key = ? AND window_start < ?`, key, keepFrom); err != nil {
		return fmt.Errorf("store: rate counter prune: %w", err)
	}
	return nil
}

// RateCounterSweep deletes every bucket older than before.
func RateCounterSweep(ctx context.Context, q Querier, before int64) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM rate_counter WHERE window_start < ?`, before); err != nil {
		return fmt.Errorf("store: rate counter sweep: %w", err)
	}
	return nil
}
