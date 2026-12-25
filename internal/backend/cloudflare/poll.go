package cloudflare

import (
	"context"
	"errors"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// PollInterval is how often cf_verify_poll runs per pending destination.
const PollInterval = 60

// Poll is the outcome of one verification poll.
type Poll struct {
	// Verified means Cloudflare confirmed the address and the row is now
	// verified (cf_verified_at and verified_at set).
	Verified bool
	// Expired means the 24 h window passed without verification; polling
	// stopped and the UI shows "verification expired, resend".
	Expired bool
}

// PollDestination checks one destination with Cloudflare and updates the
// row. A destination without a Cloudflare address, or already verified,
// returns a zero Poll. A rate limit is returned as is for requeueing.
func (s *Service) PollDestination(ctx context.Context, d *model.Destination) (Poll, error) {
	if d == nil {
		return Poll{}, errors.New("cloudflare: nil destination")
	}
	if d.CFAddressID == "" || d.CFVerifiedAt != 0 {
		return Poll{}, nil
	}
	now := s.opts.Now().Unix()
	ok, err := s.DestinationVerified(ctx, d)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// The address was removed at Cloudflare; stop polling.
			if cerr := store.ClearDestinationCFPoll(ctx, s.opts.Store.DB, d.ID); cerr != nil && !store.IsNoRows(cerr) {
				return Poll{}, cerr
			}
			d.CFPollUntil = 0
			return Poll{Expired: true}, nil
		}
		return Poll{}, err
	}
	if ok {
		if err := store.MarkDestinationVerified(ctx, s.opts.Store.DB, d.ID, now, true); err != nil {
			return Poll{}, err
		}
		d.CFVerifiedAt = now
		if d.VerifiedAt == 0 {
			d.VerifiedAt = now
		}
		d.CFPollUntil = 0
		return Poll{Verified: true}, nil
	}
	if d.CFPollUntil != 0 && d.CFPollUntil <= now {
		if err := store.ClearDestinationCFPoll(ctx, s.opts.Store.DB, d.ID); err != nil && !store.IsNoRows(err) {
			return Poll{}, err
		}
		d.CFPollUntil = 0
		return Poll{Expired: true}, nil
	}
	return Poll{}, nil
}

// PollPending polls every destination still inside its window. It is the
// body of the cf_verify_poll job: the jobs step calls it every 60 s. It
// stops at the first rate limit and returns that error so the job is
// requeued after RetryAfter.
func (s *Service) PollPending(ctx context.Context) (checked, verified int, err error) {
	pending, err := store.DestinationsPendingCFPoll(ctx, s.opts.Store.DB, s.opts.Now().Unix())
	if err != nil {
		return 0, 0, err
	}
	for i := range pending {
		d := &pending[i]
		res, err := s.PollDestination(ctx, d)
		if err != nil {
			if errors.Is(err, ErrRateLimited) || errors.Is(err, ErrTokenMissing) {
				return checked, verified, err
			}
			s.log.Warn("verify poll", "destination", d.ID, "err", err)
			continue
		}
		checked++
		if res.Verified {
			verified++
		}
	}
	// Destinations past the window that nothing polled: mark expired.
	all, err := store.ListDestinations(ctx, s.opts.Store.DB)
	if err != nil {
		return checked, verified, err
	}
	now := s.opts.Now().Unix()
	for _, d := range all {
		if d.CFAddressID != "" && d.CFVerifiedAt == 0 && d.CFPollUntil != 0 && d.CFPollUntil <= now {
			if err := store.ClearDestinationCFPoll(ctx, s.opts.Store.DB, d.ID); err != nil && !store.IsNoRows(err) {
				return checked, verified, err
			}
		}
	}
	return checked, verified, nil
}

// VerificationExpired reports the UI state "verification expired, resend":
// a Cloudflare address exists, is not verified and polling has stopped.
func VerificationExpired(d *model.Destination) bool {
	return d != nil && d.CFAddressID != "" && d.CFVerifiedAt == 0 && d.CFPollUntil == 0
}
