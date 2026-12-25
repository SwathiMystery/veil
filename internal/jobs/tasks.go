package jobs

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Built in periodic task names (RunPeriodic accepts them).
const (
	TaskHeldExpire   = "held_expire"
	TaskPurge        = "purge"
	TaskExpire       = "expire"
	TaskDedupeSweep  = "dedupe_sweep"
	TaskCFVerifyPoll = "cf_verify_poll_schedule"
	TaskDNSCheck     = "dns_check_schedule"
	TaskOptimize     = "optimize"
)

// Schedules of section 5 ("Jobs (every 30 s)").
const (
	heldExpireEvery  = DefaultInterval
	purgeEvery       = 5 * time.Minute
	expireEvery      = 5 * time.Minute
	dedupeEvery      = time.Hour
	verifyPollEvery  = time.Minute
	dnsCheckEvery    = 24 * time.Hour
	optimizeEvery    = 24 * time.Hour
	DedupeRetention  = 24 * time.Hour
	UploadRetention  = 24 * time.Hour
	purgeBatch       = 200
	heldExpireBatch  = 500
	verifyPollBatch  = 100
	dnsCheckJobBatch = 100
)

func (r *Runner) registerBuiltins() {
	r.Periodic(TaskHeldExpire, heldExpireEvery, r.taskHeldExpire)
	r.Periodic(TaskPurge, purgeEvery, r.taskPurge)
	r.Periodic(TaskExpire, expireEvery, r.taskExpire)
	r.Periodic(TaskDedupeSweep, dedupeEvery, r.taskDedupeSweep)
	r.Periodic(TaskCFVerifyPoll, verifyPollEvery, r.taskScheduleVerifyPoll)
	r.Periodic(TaskDNSCheck, dnsCheckEvery, r.taskScheduleDNSCheck)
	r.Periodic(TaskOptimize, optimizeEvery, r.taskOptimize)
}

// taskHeldExpire discards held messages whose held_until has passed and
// drops their raw bytes.
func (r *Runner) taskHeldExpire(ctx context.Context) error {
	now := r.opts.Now().Unix()
	var n int64
	err := r.opts.Store.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM message WHERE status = ? AND held_until IS NOT NULL AND held_until < ? LIMIT ?`,
			model.MessageHeld, now, heldExpireBatch)
		if err != nil {
			return err
		}
		var idsDue []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			idsDue = append(idsDue, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range idsDue {
			if _, err := tx.ExecContext(ctx, `UPDATE message SET status = ?, error = ? WHERE id = ?`,
				model.MessageDiscarded, "held message expired", id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM message_blob WHERE message_id = ?`, id); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("jobs: held expiry: %w", err)
	}
	if n > 0 {
		r.log.Info("held messages expired", "count", n)
	}
	return nil
}

// taskPurge deletes identities and aliases whose purge_after has passed. For
// every alias going away it calls OnAliasPurge (backend rule removal) and
// inserts burned_address first, so the address can never be reissued.
// Messages, contacts and custom fields follow through ON DELETE CASCADE.
func (r *Runner) taskPurge(ctx context.Context) error {
	now := r.opts.Now().Unix()
	db := r.opts.Store.DB

	// Aliases due on their own or through their identity.
	rows, err := db.QueryContext(ctx, `SELECT a.id, a.identity_id, a.domain_id, a.local_part, a.address, a.format,
		a.status, a.policy, a.destination_id, COALESCE(a.cf_rule_id, ''), a.created_at, a.updated_at,
		COALESCE(a.deleted_at, 0), COALESCE(a.purge_after, 0)
		FROM alias a LEFT JOIN identity i ON i.id = a.identity_id
		WHERE (a.purge_after IS NOT NULL AND a.purge_after < ?)
		   OR (i.purge_after IS NOT NULL AND i.purge_after < ?)
		LIMIT ?`, now, now, purgeBatch)
	if err != nil {
		return fmt.Errorf("jobs: purge select aliases: %w", err)
	}
	var aliases []model.Alias
	for rows.Next() {
		var a model.Alias
		if err := rows.Scan(&a.ID, &a.IdentityID, &a.DomainID, &a.LocalPart, &a.Address, &a.Format, &a.Status,
			&a.Policy, &a.DestinationID, &a.CFRuleID, &a.CreatedAt, &a.UpdatedAt, &a.DeletedAt, &a.PurgeAfter); err != nil {
			rows.Close()
			return fmt.Errorf("jobs: purge scan alias: %w", err)
		}
		aliases = append(aliases, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("jobs: purge aliases: %w", err)
	}

	blocked := map[string]bool{} // identity ids whose alias purge failed this round
	purgedAliases := 0
	for _, a := range aliases {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if r.opts.OnAliasPurge != nil {
			if err := r.opts.OnAliasPurge(ctx, a); err != nil {
				r.log.Warn("alias purge deferred by backend", "alias", a.ID, "err", err)
				blocked[a.IdentityID] = true
				continue
			}
		}
		err := r.opts.Store.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO burned_address (address, burned_at) VALUES (?, ?)
				ON CONFLICT(address) DO NOTHING`, a.Address, now); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM alias WHERE id = ?`, a.ID)
			return err
		})
		if err != nil {
			r.log.Error("purge alias", "alias", a.ID, "err", err)
			blocked[a.IdentityID] = true
			continue
		}
		purgedAliases++
		r.audit(ctx, "alias_purged", "alias="+a.ID)
	}

	// Identities due whose aliases are all gone.
	idRows, err := db.QueryContext(ctx, `SELECT id FROM identity WHERE purge_after IS NOT NULL AND purge_after < ? LIMIT ?`, now, purgeBatch)
	if err != nil {
		return fmt.Errorf("jobs: purge select identities: %w", err)
	}
	var identities []string
	for idRows.Next() {
		var id string
		if err := idRows.Scan(&id); err != nil {
			idRows.Close()
			return fmt.Errorf("jobs: purge scan identity: %w", err)
		}
		identities = append(identities, id)
	}
	idRows.Close()
	if err := idRows.Err(); err != nil {
		return fmt.Errorf("jobs: purge identities: %w", err)
	}
	purgedIdentities := 0
	for _, id := range identities {
		if blocked[id] {
			continue
		}
		var remaining int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alias WHERE identity_id = ?`, id).Scan(&remaining); err != nil {
			return fmt.Errorf("jobs: purge count aliases: %w", err)
		}
		if remaining > 0 {
			// Aliases beyond this round's batch; next run finishes.
			continue
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM identity WHERE id = ?`, id); err != nil {
			r.log.Error("purge identity", "identity", id, "err", err)
			continue
		}
		purgedIdentities++
		r.audit(ctx, "identity_purged", "identity="+id)
	}
	if purgedAliases > 0 || purgedIdentities > 0 {
		r.log.Info("purged", "aliases", purgedAliases, "identities", purgedIdentities)
	}
	return nil
}

// taskExpire removes expired sessions and pairing codes, clears expired
// destination verification codes, drops stale import uploads and finished
// job rows past retention.
func (r *Runner) taskExpire(ctx context.Context) error {
	now := r.opts.Now().Unix()
	db := r.opts.Store.DB
	steps := []struct {
		name  string
		query string
		args  []any
	}{
		{"sessions", `DELETE FROM session WHERE expires_at < ?`, []any{now}},
		{"pairing codes", `DELETE FROM pairing_code WHERE expires_at < ? OR used_at IS NOT NULL`, []any{now}},
		{"verification codes", `UPDATE destination SET verify_code_hmac = NULL, verify_expires_at = NULL, verify_attempts = 0
			WHERE verify_code_hmac IS NOT NULL AND verify_expires_at IS NOT NULL AND verify_expires_at < ?`, []any{now}},
		{"import uploads", `DELETE FROM import_upload WHERE created_at < ?`, []any{now - int64(UploadRetention/time.Second)}},
	}
	for _, s := range steps {
		res, err := db.ExecContext(ctx, s.query, s.args...)
		if err != nil {
			return fmt.Errorf("jobs: expire %s: %w", s.name, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			r.log.Debug("expired", "what", s.name, "rows", n)
		}
	}
	if n, err := store.DeleteDoneJobs(ctx, db, now-int64(DoneRetention/time.Second)); err != nil {
		return fmt.Errorf("jobs: expire jobs: %w", err)
	} else if n > 0 {
		r.log.Debug("expired", "what", "done jobs", "rows", n)
	}
	return nil
}

// taskDedupeSweep drops ingress_dedupe hashes older than 24 hours.
func (r *Runner) taskDedupeSweep(ctx context.Context) error {
	cutoff := r.opts.Now().Add(-DedupeRetention).Unix()
	res, err := r.opts.Store.DB.ExecContext(ctx, `DELETE FROM ingress_dedupe WHERE seen_at < ?`, cutoff)
	if err != nil {
		return fmt.Errorf("jobs: dedupe sweep: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		r.log.Debug("dedupe sweep", "rows", n)
	}
	return nil
}

// taskScheduleVerifyPoll queues one cf_verify_poll job per destination that
// Cloudflare has not verified yet, while cf_poll_until is in the future.
// It does nothing until a handler for the kind is registered.
func (r *Runner) taskScheduleVerifyPoll(ctx context.Context) error {
	if _, ok := r.handler(model.JobCFVerifyPoll); !ok {
		return nil
	}
	now := r.opts.Now().Unix()
	rows, err := r.opts.Store.DB.QueryContext(ctx, `SELECT id FROM destination
		WHERE cf_address_id IS NOT NULL AND cf_verified_at IS NULL AND cf_poll_until IS NOT NULL AND cf_poll_until > ?
		LIMIT ?`, now, verifyPollBatch)
	if err != nil {
		return fmt.Errorf("jobs: verify poll select: %w", err)
	}
	var due []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return fmt.Errorf("jobs: verify poll scan: %w", err)
		}
		due = append(due, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range due {
		if _, _, err := r.EnqueueUnique(ctx, model.JobCFVerifyPoll, map[string]string{"destination_id": id}, now); err != nil {
			return err
		}
	}
	return nil
}

// taskScheduleDNSCheck queues one dns_check job per domain once a day. It
// does nothing until a handler for the kind is registered.
func (r *Runner) taskScheduleDNSCheck(ctx context.Context) error {
	if _, ok := r.handler(model.JobDNSCheck); !ok {
		return nil
	}
	now := r.opts.Now().Unix()
	rows, err := r.opts.Store.DB.QueryContext(ctx, `SELECT id FROM domain ORDER BY created_at LIMIT ?`, dnsCheckJobBatch)
	if err != nil {
		return fmt.Errorf("jobs: dns check select: %w", err)
	}
	var domains []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return fmt.Errorf("jobs: dns check scan: %w", err)
		}
		domains = append(domains, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range domains {
		if _, _, err := r.EnqueueUnique(ctx, model.JobDNSCheck, map[string]string{"domain_id": id}, now); err != nil {
			return err
		}
	}
	return nil
}

// taskOptimize runs PRAGMA optimize.
func (r *Runner) taskOptimize(ctx context.Context) error {
	if err := r.opts.Store.Optimize(ctx); err != nil {
		return fmt.Errorf("jobs: optimize: %w", err)
	}
	return nil
}

func (r *Runner) audit(ctx context.Context, event, detail string) {
	if r.opts.Audit != nil {
		r.opts.Audit(ctx, "system", event, detail)
	}
}
