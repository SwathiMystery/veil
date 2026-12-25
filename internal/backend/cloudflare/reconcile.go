package cloudflare

import (
	"context"
	"errors"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Reconcile compares the zone's rules with the alias table (section 7.2).
//
// Rules mode: veil-named rules map back to aliases (managed); rules veil
// did not create are reported unmanaged; veil-named rules whose alias no
// longer exists (a purge whose provider call failed, a restored backup) are
// deleted and counted as repaired, so a leaked drop or forward rule never
// outlives its alias; non-deleted aliases without a rule are reported
// missing and re-created (repaired) when their destination is
// Cloudflare-verified, otherwise their backend_error is set. Deleted
// aliases whose shield rule vanished are left alone (the catch-all decides
// their fate, as on soft delete).
//
// Worker mode: a catch-all that does not run the worker is repaired; any
// leftover veil rule, for a known or an unknown alias, is deleted and
// counted as repaired; foreign rules are reported unmanaged.
//
// cf_rules_count is set to the zone's total rule count (the 200 limit is
// per zone) and reconciled_at to now.
func (s *Service) Reconcile(ctx context.Context, dom *model.Domain) (backend.Report, error) {
	rep := backend.Report{Unmanaged: []backend.UnmanagedRule{}, Missing: []string{}}
	if dom == nil {
		return rep, errors.New("cloudflare: nil domain")
	}
	if dom.CFZoneID == "" {
		return rep, ErrZoneMissing
	}
	c := s.Client()
	rules, err := c.ListRules(ctx, dom.CFZoneID)
	if err != nil {
		return rep, err
	}
	aliases, err := store.AliasesForDomain(ctx, s.opts.Store.DB, dom.ID)
	if err != nil {
		return rep, err
	}
	byID := map[string]store.DomainAlias{}
	for _, a := range aliases {
		byID[a.ID] = a
	}
	now := s.opts.Now().Unix()
	total := len(rules)
	seen := map[string]string{} // alias id to rule id

	for _, r := range rules {
		aliasID, _, ok := ParseRuleName(r.Name)
		if !ok {
			rep.Unmanaged = append(rep.Unmanaged, backend.UnmanagedRule{RuleID: r.ID, Matcher: describeMatcher(r), Actions: describeActions(r)})
			continue
		}
		a, known := byID[aliasID]
		if !known {
			// A veil rule for an alias that is gone from the table: the
			// purge that should have removed it failed or never ran, so
			// clean it up now instead of listing it as somebody else's.
			if err := c.DeleteRule(ctx, dom.CFZoneID, r.ID); err != nil && !errors.Is(err, ErrNotFound) {
				return rep, err
			}
			total--
			rep.Repaired++
			s.log.Info("reconcile: removed rule of a purged alias", "domain", dom.Name, "rule", r.ID, "alias", aliasID)
			continue
		}
		if s.mode == backend.CloudflareWorker {
			// Leftover from rules mode: the catch-all handles everything.
			if err := c.DeleteRule(ctx, dom.CFZoneID, r.ID); err != nil && !errors.Is(err, ErrNotFound) {
				return rep, err
			}
			total--
			rep.Repaired++
			if a.CFRuleID != "" {
				if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, "", now); err != nil && !store.IsNoRows(err) {
					return rep, err
				}
			}
			continue
		}
		if _, dup := seen[aliasID]; dup {
			// Two rules for one alias: keep the one the row points at,
			// otherwise the first, and drop the other.
			keep := seen[aliasID]
			drop := r.ID
			if a.CFRuleID == r.ID {
				keep, drop = r.ID, keep
			}
			if err := c.DeleteRule(ctx, dom.CFZoneID, drop); err != nil && !errors.Is(err, ErrNotFound) {
				return rep, err
			}
			total--
			rep.Repaired++
			seen[aliasID] = keep
			if a.CFRuleID != keep {
				if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, keep, now); err != nil && !store.IsNoRows(err) {
					return rep, err
				}
			}
			continue
		}
		seen[aliasID] = r.ID
		rep.Managed++
		if a.CFRuleID != r.ID {
			if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, r.ID, now); err != nil && !store.IsNoRows(err) {
				return rep, err
			}
		}
	}

	switch s.mode {
	case backend.CloudflareWorker:
		cur, err := c.GetCatchAll(ctx, dom.CFZoneID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return rep, err
		}
		if !IsWorkerCatchAll(cur) {
			if _, err := c.SetCatchAll(ctx, dom.CFZoneID, CatchAllWorker()); err != nil {
				return rep, err
			}
			rep.Repaired++
		}
	default:
		dests := map[string]*model.Destination{}
		for _, a := range aliases {
			if a.Status == model.AliasDeleted {
				if _, ok := seen[a.ID]; !ok && a.CFRuleID != "" {
					if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, "", now); err != nil && !store.IsNoRows(err) {
						return rep, err
					}
				}
				continue
			}
			if _, ok := seen[a.ID]; ok {
				continue
			}
			rep.Missing = append(rep.Missing, a.ID)
			var rule Rule
			if a.Status == model.AliasDisabled {
				rule = DropRule(a.ID, a.Address, false)
			} else {
				d, ok := dests[a.DestinationID]
				if !ok {
					d, err = store.GetDestination(ctx, s.opts.Store.DB, a.DestinationID)
					if err != nil {
						return rep, err
					}
					dests[a.DestinationID] = d
				}
				if d.CFVerifiedAt == 0 {
					if err := store.SetAliasBackendError(ctx, s.opts.Store.DB, a.ID, ErrDestinationUnverified.Message); err != nil && !store.IsNoRows(err) {
						return rep, err
					}
					continue
				}
				rule = ForwardRule(a.ID, a.Address, d.Address)
			}
			r, err := c.CreateRule(ctx, dom.CFZoneID, rule)
			if err != nil {
				return rep, err
			}
			total++
			rep.Repaired++
			rep.Managed++
			if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, r.ID, now); err != nil && !store.IsNoRows(err) {
				return rep, err
			}
		}
	}

	if err := store.SetDomainRulesCount(ctx, s.opts.Store.DB, dom.ID, int64(total), now); err != nil && !store.IsNoRows(err) {
		return rep, err
	}
	dom.CFRulesCount = int64(total)
	dom.ReconciledAt = now
	return rep, nil
}
