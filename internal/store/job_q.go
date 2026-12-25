package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

// Job queue queries (docs/SPEC.md section 5, table job). Owned by the egress
// and jobs step. A job is pending while done_at IS NULL; there is no running
// state because one runner goroutine drains the table.

const jobCols = `id, kind, payload, run_at, attempts, last_error, done_at`

func scanJob(sc interface{ Scan(dest ...any) error }) (*model.Job, error) {
	var (
		j         model.Job
		lastError sql.NullString
		doneAt    sql.NullInt64
	)
	if err := sc.Scan(&j.ID, &j.Kind, &j.Payload, &j.RunAt, &j.Attempts, &lastError, &doneAt); err != nil {
		return nil, err
	}
	j.LastError = Str(lastError)
	j.DoneAt = Int(doneAt)
	return &j, nil
}

// InsertJob inserts a pending job. Payload must be JSON and never secrets.
func InsertJob(ctx context.Context, q Querier, j *model.Job) error {
	if j.Payload == "" {
		j.Payload = "{}"
	}
	_, err := q.ExecContext(ctx, `INSERT INTO job (`+jobCols+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		j.ID, j.Kind, j.Payload, j.RunAt, j.Attempts, NullString(j.LastError), NullInt(j.DoneAt))
	if err != nil {
		return fmt.Errorf("store: insert job: %w", err)
	}
	return nil
}

// GetJob returns one job or sql.ErrNoRows.
func GetJob(ctx context.Context, q Querier, id string) (*model.Job, error) {
	j, err := scanJob(q.QueryRowContext(ctx, `SELECT `+jobCols+` FROM job WHERE id = ?`, id))
	if err != nil {
		return nil, fmt.Errorf("store: get job %s: %w", id, err)
	}
	return j, nil
}

// DueJobs returns pending jobs whose run_at has passed, oldest first.
func DueJobs(ctx context.Context, q Querier, now int64, limit int) ([]model.Job, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := q.QueryContext(ctx, `SELECT `+jobCols+` FROM job WHERE done_at IS NULL AND run_at <= ?
		ORDER BY run_at, id LIMIT ?`, now, limit)
	if err != nil {
		return nil, fmt.Errorf("store: due jobs: %w", err)
	}
	defer rows.Close()
	var out []model.Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("store: due jobs: %w", err)
		}
		out = append(out, *j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: due jobs: %w", err)
	}
	return out, nil
}

// ListJobs returns jobs of a kind ("" for all), pending only unless
// includeDone, newest run_at first.
func ListJobs(ctx context.Context, q Querier, kind string, includeDone bool, limit int) ([]model.Job, error) {
	if limit <= 0 {
		limit = 200
	}
	query := `SELECT ` + jobCols + ` FROM job WHERE 1 = 1`
	var args []any
	if kind != "" {
		query += ` AND kind = ?`
		args = append(args, kind)
	}
	if !includeDone {
		query += ` AND done_at IS NULL`
	}
	query += ` ORDER BY run_at DESC, id LIMIT ?`
	args = append(args, limit)
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list jobs: %w", err)
	}
	defer rows.Close()
	out := []model.Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list jobs: %w", err)
		}
		out = append(out, *j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list jobs: %w", err)
	}
	return out, nil
}

// PendingJobExists reports whether a pending job of kind with exactly this
// payload is already queued; schedulers use it to avoid duplicates.
func PendingJobExists(ctx context.Context, q Querier, kind, payload string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM job WHERE kind = ? AND payload = ? AND done_at IS NULL`, kind, payload).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: pending job exists: %w", err)
	}
	return n > 0, nil
}

// CompleteJob marks a job done. A last error text may be recorded when the
// job is being abandoned after its retries.
func CompleteJob(ctx context.Context, q Querier, id string, now int64, lastErr string) error {
	_, err := q.ExecContext(ctx, `UPDATE job SET done_at = ?, last_error = ? WHERE id = ?`,
		now, NullString(truncateErr(lastErr)), id)
	if err != nil {
		return fmt.Errorf("store: complete job: %w", err)
	}
	return nil
}

// RetryJob reschedules a failed job: attempts incremented, run_at moved,
// error recorded.
func RetryJob(ctx context.Context, q Querier, id string, runAt int64, lastErr string) error {
	_, err := q.ExecContext(ctx, `UPDATE job SET attempts = attempts + 1, run_at = ?, last_error = ? WHERE id = ?`,
		runAt, NullString(truncateErr(lastErr)), id)
	if err != nil {
		return fmt.Errorf("store: retry job: %w", err)
	}
	return nil
}

// DeleteJob removes a job row. It returns sql.ErrNoRows when nothing matched.
func DeleteJob(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM job WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: delete job %s: %w", id, sql.ErrNoRows)
	}
	return nil
}

// DeleteDoneJobs removes finished jobs older than before and returns the
// count.
func DeleteDoneJobs(ctx context.Context, q Querier, before int64) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM job WHERE done_at IS NOT NULL AND done_at < ?`, before)
	if err != nil {
		return 0, fmt.Errorf("store: delete done jobs: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// MetaGet reads a meta row, "" when absent.
func MetaGet(ctx context.Context, q Querier, key string) (string, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if err != nil {
		if IsNoRows(err) {
			return "", nil
		}
		return "", fmt.Errorf("store: meta %s: %w", key, err)
	}
	return v, nil
}

// MetaSet upserts a meta row.
func MetaSet(ctx context.Context, q Querier, key, value string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("store: set meta %s: %w", key, err)
	}
	return nil
}
