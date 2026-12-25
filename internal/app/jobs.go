package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/jobs"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Sweep intervals for the periodic tasks this package adds on top of the
// runner's built ins (section 5, "Jobs (every 30 s)").
const (
	authSweepEvery    = 5 * time.Minute
	counterSweepEvery = 5 * time.Minute
	// releaseApprovedEvery is how often held messages of contacts approved
	// while the vault was locked are forwarded (section 7.6 step 7); the
	// unlock hook runs the same sweep at once.
	releaseApprovedEvery = jobs.DefaultInterval
	// unverifiedRetry is the wait before a provider job meets a destination
	// Cloudflare has not verified yet; the verification poll re-pushes the
	// aliases as soon as it sees the address verified, so this is only a
	// backstop.
	unverifiedRetry = 30 * time.Minute
	// hookTimeout bounds the work the unlock hook does in the background.
	hookTimeout = 2 * time.Minute
)

// registerJobs attaches the durable job kinds of section 5 to the runner
// and the periodic sweeps the auth and ratelimit packages ask for.
func registerJobs(s *Services) {
	r := s.Jobs

	// cf_sync_alias {alias_id}: re-push an alias whose provider call failed.
	r.Register(model.JobCFSyncAlias, func(ctx context.Context, job model.Job) error {
		var p struct {
			AliasID string `json:"alias_id"`
		}
		if err := jobs.Payload(job, &p); err != nil || p.AliasID == "" {
			return jobs.Permanent(fmt.Errorf("cf_sync_alias: bad payload: %w", err))
		}
		_, err := s.Alias.Sync(ctx, p.AliasID)
		return jobError(err)
	})

	// cf_verify_poll {destination_id}: ask Cloudflare whether the address
	// is verified yet (section 7.2).
	r.Register(model.JobCFVerifyPoll, func(ctx context.Context, job model.Job) error {
		var p struct {
			DestinationID string `json:"destination_id"`
		}
		if err := jobs.Payload(job, &p); err != nil || p.DestinationID == "" {
			return jobs.Permanent(fmt.Errorf("cf_verify_poll: bad payload: %w", err))
		}
		d, err := store.GetDestination(ctx, s.Store.DB, p.DestinationID)
		if err != nil {
			return jobError(err)
		}
		res, err := s.CFRules.PollDestination(ctx, d)
		if err != nil {
			return jobError(err)
		}
		if res.Verified {
			// Aliases created while the address was unverified carry a
			// backend_error and no rule (cf_sync_alias gave up after its
			// attempts); push them now that Cloudflare accepts the target.
			s.resyncDestinationAliases(ctx, d.ID)
		}
		return nil
	})

	// cf_reconcile {domain_id}: compare provider rules with the alias table.
	r.Register(model.JobCFReconcile, func(ctx context.Context, job model.Job) error {
		var p struct {
			DomainID string `json:"domain_id"`
		}
		if err := jobs.Payload(job, &p); err != nil || p.DomainID == "" {
			return jobs.Permanent(fmt.Errorf("cf_reconcile: bad payload: %w", err))
		}
		_, err := s.Backends.Reconcile(ctx, p.DomainID)
		return jobError(err)
	})

	// dns_check {domain_id}: live checklist, stores dns_ok.
	r.Register(model.JobDNSCheck, func(ctx context.Context, job model.Job) error {
		var p struct {
			DomainID string `json:"domain_id"`
		}
		if err := jobs.Payload(job, &p); err != nil || p.DomainID == "" {
			return jobs.Permanent(fmt.Errorf("dns_check: bad payload: %w", err))
		}
		_, err := s.Backends.DNS(ctx, p.DomainID, true)
		return jobError(err)
	})

	r.Periodic("auth_sweep", authSweepEvery, s.Auth.Sweep)
	r.Periodic("rate_counter_sweep", counterSweepEvery, s.Counters.Sweep)
	r.Periodic("release_approved", releaseApprovedEvery, func(ctx context.Context) error {
		_, err := s.Mail.ReleaseApproved(ctx)
		return err
	})
	// The same sweep right after an unlock, so mail approved while locked
	// leaves within seconds rather than on the next tick or poll.
	s.Vault.SetOnUnlock(func() {
		ctx, cancel := context.WithTimeout(context.Background(), hookTimeout)
		defer cancel()
		n, err := s.Mail.ReleaseApproved(ctx)
		if err != nil {
			s.Logger.Warn("release approved held messages after unlock", "err", err)
		} else if n > 0 {
			s.Logger.Info("released held messages of approved contacts after unlock", "count", n)
		}
	})
}

// resyncDestinationAliases re-pushes every live alias forwarding to the
// destination (alias.Service.Sync); failures are logged and left to the
// row's backend_error, since the poll job itself succeeded.
func (s *Services) resyncDestinationAliases(ctx context.Context, destID string) {
	ids, err := store.AliasIDsByDestination(ctx, s.Store.DB, destID)
	if err != nil {
		s.Logger.Warn("list aliases of verified destination", "destination", destID, "err", err)
		return
	}
	for _, id := range ids {
		if _, err := s.Alias.Sync(ctx, id); err != nil {
			s.Logger.Warn("re-push alias after destination verification", "alias", id, "err", err)
		}
	}
}

// jobError maps service errors onto the runner's retry vocabulary: a
// Cloudflare 429 waits for its Retry-After, an unverified destination
// waits unverifiedRetry (the verification poll re-pushes sooner), a
// vanished row is permanent, everything else follows the default backoff.
func jobError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, cloudflare.ErrDestinationUnverified) {
		return jobs.RetryIn(unverifiedRetry, err)
	}
	if errors.Is(err, cloudflare.ErrRateLimited) {
		d, _ := cloudflare.RetryAfter(err)
		if d <= 0 {
			d = cloudflare.DefaultRetry
		}
		return jobs.RetryIn(d, err)
	}
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, model.ErrNotFound) {
		return jobs.Permanent(err)
	}
	return err
}
