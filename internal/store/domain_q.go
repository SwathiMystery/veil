package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

// Domain queries (backends and DNS step). Every function takes a Querier so
// it runs inside or outside a transaction. Column conventions follow
// docs/CONTRACTS.md: zero means NULL for nullable TEXT, INTEGER and BLOB.

const domainCols = `id, name, reply_domain, backend, catch_all, catch_all_regex, cf_zone_id,
	worker_secret_senc, dkim_selector, dkim_priv_senc, dkim_pub_txt, dns_ok, dns_checked_at,
	cf_rules_count, created_at, reconciled_at`

func scanDomain(row interface{ Scan(...any) error }) (*model.Domain, error) {
	var (
		d                             model.Domain
		regex, zone, selector, pubTXT sql.NullString
		checkedAt, reconciledAt       sql.NullInt64
		dnsOK                         int64
		workerSecret, dkimPriv        []byte
	)
	err := row.Scan(&d.ID, &d.Name, &d.ReplyDomain, &d.Backend, &d.CatchAll, &regex, &zone,
		&workerSecret, &selector, &dkimPriv, &pubTXT, &dnsOK, &checkedAt,
		&d.CFRulesCount, &d.CreatedAt, &reconciledAt)
	if err != nil {
		return nil, err
	}
	d.CatchAllRegex = Str(regex)
	d.CFZoneID = Str(zone)
	d.WorkerSecretSenc = workerSecret
	d.DKIMSelector = Str(selector)
	d.DKIMPrivSenc = dkimPriv
	d.DKIMPubTXT = Str(pubTXT)
	d.DNSOK = dnsOK != 0
	d.DNSCheckedAt = Int(checkedAt)
	d.ReconciledAt = Int(reconciledAt)
	return &d, nil
}

// InsertDomain writes a new domain row. ReplyDomain defaults to Name and
// CatchAll to "reject" when empty.
func InsertDomain(ctx context.Context, q Querier, d *model.Domain) error {
	if d.ReplyDomain == "" {
		d.ReplyDomain = d.Name
	}
	if d.CatchAll == "" {
		d.CatchAll = model.CatchAllReject
	}
	if d.CreatedAt == 0 {
		d.CreatedAt = Now()
	}
	_, err := q.ExecContext(ctx, `INSERT INTO domain (`+domainCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Name, d.ReplyDomain, d.Backend, d.CatchAll, NullString(d.CatchAllRegex), NullString(d.CFZoneID),
		NullBytes(d.WorkerSecretSenc), NullString(d.DKIMSelector), NullBytes(d.DKIMPrivSenc), NullString(d.DKIMPubTXT),
		Bool(d.DNSOK), NullInt(d.DNSCheckedAt), d.CFRulesCount, d.CreatedAt, NullInt(d.ReconciledAt))
	if err != nil {
		return fmt.Errorf("store: insert domain: %w", err)
	}
	return nil
}

// GetDomain loads one domain by id. It returns sql.ErrNoRows when missing.
func GetDomain(ctx context.Context, q Querier, id string) (*model.Domain, error) {
	d, err := scanDomain(q.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domain WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("store: get domain: %w", err)
	}
	return d, nil
}

// GetDomainByName loads one domain by its lowercase name. It returns
// sql.ErrNoRows when missing.
func GetDomainByName(ctx context.Context, q Querier, name string) (*model.Domain, error) {
	d, err := scanDomain(q.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domain WHERE name = ?`, name))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("store: get domain by name: %w", err)
	}
	return d, nil
}

// GetDomainByHost loads the domain whose name or reply_domain equals host
// (lowercased by the caller). A name match wins over a reply_domain match
// when a reply domain of one domain is the name of another; among several
// domains sharing a reply_domain the worker mode one is preferred (it is
// the one whose worker posts under that host), then the oldest. It returns
// sql.ErrNoRows when nothing matches.
func GetDomainByHost(ctx context.Context, q Querier, host string) (*model.Domain, error) {
	d, err := scanDomain(q.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domain
		WHERE name = ? OR reply_domain = ?
		ORDER BY CASE WHEN name = ? THEN 0 ELSE 1 END,
			CASE WHEN backend = ? THEN 0 ELSE 1 END, created_at, id LIMIT 1`,
		host, host, host, model.BackendCloudflareWorker))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("store: get domain by host: %w", err)
	}
	return d, nil
}

// ListDomains returns every domain ordered by name.
func ListDomains(ctx context.Context, q Querier) ([]model.Domain, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+domainCols+` FROM domain ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list domains: %w", err)
	}
	defer rows.Close()
	var out []model.Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list domains: %w", err)
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list domains: %w", err)
	}
	return out, nil
}

// ListDomainsByBackend returns the domains of one backend ordered by name.
func ListDomainsByBackend(ctx context.Context, q Querier, backend string) ([]model.Domain, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+domainCols+` FROM domain WHERE backend = ? ORDER BY name`, backend)
	if err != nil {
		return nil, fmt.Errorf("store: list domains by backend: %w", err)
	}
	defer rows.Close()
	var out []model.Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list domains by backend: %w", err)
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list domains by backend: %w", err)
	}
	return out, nil
}

// UpdateDomainSettings writes the PATCH-able columns: reply_domain, backend,
// catch_all, catch_all_regex and cf_zone_id.
func UpdateDomainSettings(ctx context.Context, q Querier, d *model.Domain) error {
	res, err := q.ExecContext(ctx, `UPDATE domain SET reply_domain = ?, backend = ?, catch_all = ?,
		catch_all_regex = ?, cf_zone_id = ? WHERE id = ?`,
		d.ReplyDomain, d.Backend, d.CatchAll, NullString(d.CatchAllRegex), NullString(d.CFZoneID), d.ID)
	if err != nil {
		return fmt.Errorf("store: update domain: %w", err)
	}
	return oneRow(res, "domain")
}

// SetDomainDNS stores the outcome of a DNS check.
func SetDomainDNS(ctx context.Context, q Querier, id string, ok bool, checkedAt int64) error {
	res, err := q.ExecContext(ctx, `UPDATE domain SET dns_ok = ?, dns_checked_at = ? WHERE id = ?`,
		Bool(ok), NullInt(checkedAt), id)
	if err != nil {
		return fmt.Errorf("store: set domain dns: %w", err)
	}
	return oneRow(res, "domain")
}

// SetDomainRulesCount stores the Cloudflare rule count after a reconcile.
func SetDomainRulesCount(ctx context.Context, q Querier, id string, count int64, reconciledAt int64) error {
	res, err := q.ExecContext(ctx, `UPDATE domain SET cf_rules_count = ?, reconciled_at = ? WHERE id = ?`,
		count, NullInt(reconciledAt), id)
	if err != nil {
		return fmt.Errorf("store: set domain rules count: %w", err)
	}
	return oneRow(res, "domain")
}

// SetDomainDKIM stores a DKIM key: selector, S-class private key and the
// public TXT value.
func SetDomainDKIM(ctx context.Context, q Querier, id, selector string, privSenc []byte, pubTXT string) error {
	res, err := q.ExecContext(ctx, `UPDATE domain SET dkim_selector = ?, dkim_priv_senc = ?, dkim_pub_txt = ? WHERE id = ?`,
		NullString(selector), NullBytes(privSenc), NullString(pubTXT), id)
	if err != nil {
		return fmt.Errorf("store: set domain dkim: %w", err)
	}
	return oneRow(res, "domain")
}

// SetDomainWorkerSecret stores the S-class worker HMAC key.
func SetDomainWorkerSecret(ctx context.Context, q Querier, id string, senc []byte) error {
	res, err := q.ExecContext(ctx, `UPDATE domain SET worker_secret_senc = ? WHERE id = ?`, NullBytes(senc), id)
	if err != nil {
		return fmt.Errorf("store: set domain worker secret: %w", err)
	}
	return oneRow(res, "domain")
}

// DeleteDomain removes the row. The alias.domain_id foreign key makes this
// fail while any alias row still references it; callers check
// CountDomainAliases first and answer 409 aliases_exist.
func DeleteDomain(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM domain WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete domain: %w", err)
	}
	return oneRow(res, "domain")
}

// CountDomainAliases counts alias rows of a domain. Purged aliases have no
// row, so any count above zero blocks DELETE /v1/domains/{id}.
func CountDomainAliases(ctx context.Context, q Querier, domainID string) (int64, error) {
	var n int64
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM alias WHERE domain_id = ?`, domainID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count domain aliases: %w", err)
	}
	return n, nil
}

// DomainAlias is the subset of an alias row the backends need for
// reconcile and mode switching.
type DomainAlias struct {
	ID            string
	Address       string
	Status        string
	DestinationID string
	CFRuleID      string
}

// AliasesForDomain lists the aliases of a domain (all statuses) ordered by
// creation time. Full alias rows live in alias_q.go (mail core step).
func AliasesForDomain(ctx context.Context, q Querier, domainID string) ([]DomainAlias, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, address, status, destination_id, cf_rule_id
		FROM alias WHERE domain_id = ? ORDER BY created_at, id`, domainID)
	if err != nil {
		return nil, fmt.Errorf("store: aliases for domain: %w", err)
	}
	defer rows.Close()
	var out []DomainAlias
	for rows.Next() {
		var a DomainAlias
		var rule sql.NullString
		if err := rows.Scan(&a.ID, &a.Address, &a.Status, &a.DestinationID, &rule); err != nil {
			return nil, fmt.Errorf("store: aliases for domain: %w", err)
		}
		a.CFRuleID = Str(rule)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: aliases for domain: %w", err)
	}
	return out, nil
}

// SetAliasBackendRef records the provider reference of an alias after a
// successful push (cf_rule_id, backend_synced_at = now, backend_error
// cleared). A failed push is recorded with SetAliasBackendError.
func SetAliasBackendRef(ctx context.Context, q Querier, aliasID, ref string, syncedAt int64) error {
	res, err := q.ExecContext(ctx, `UPDATE alias SET cf_rule_id = ?, backend_synced_at = ?, backend_error = NULL,
		updated_at = ? WHERE id = ?`, NullString(ref), NullInt(syncedAt), Now(), aliasID)
	if err != nil {
		return fmt.Errorf("store: set alias backend ref: %w", err)
	}
	return oneRow(res, "alias")
}

// SetAliasBackendError stores the last provider error of an alias (the red
// "not synced" state). An empty message clears it.
func SetAliasBackendError(ctx context.Context, q Querier, aliasID, msg string) error {
	res, err := q.ExecContext(ctx, `UPDATE alias SET backend_error = ?, updated_at = ? WHERE id = ?`,
		NullString(msg), Now(), aliasID)
	if err != nil {
		return fmt.Errorf("store: set alias backend error: %w", err)
	}
	return oneRow(res, "alias")
}

// oneRow turns a zero RowsAffected into sql.ErrNoRows so callers can answer
// 404 through IsNoRows.
func oneRow(res sql.Result, what string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: %s rows affected: %w", what, err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
