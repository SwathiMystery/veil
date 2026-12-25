package identity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/gen"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// List pagination bounds of section 6.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// MatchCrossOrigin is the match.reason when the frame host and the top
// host have different registrable domains.
const MatchCrossOrigin = "cross_origin_frame"

// List returns identities filtered by q.Q (label, sites, username contain,
// case insensitive), q.Host (registrable domain equals one of the identity's
// sites), q.Favorite and q.Deleted (the trash). Items are newest first; the
// cursor is the id of the last item of the previous page. Every item
// carries the cross origin verdict for q.Host against q.TopHost.
//
// Only the rows that can appear on the page are decrypted: the host path
// resolves ids through the vault site index (section 4.3) and the plain
// list pages in SQL by (created_at, id). A full scan happens only when q.Q
// is set, because the searched columns are encrypted, or when the trash is
// filtered by host, because deleted identities are not in the index.
func (s *Service) List(ctx context.Context, q model.IdentityQuery) ([]model.IdentityItem, string, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	hostKey, topKey := vault.SiteKey(q.Host), vault.SiteKey(q.TopHost)
	match := model.Match{Allowed: true}
	if q.Host != "" && q.TopHost != "" && hostKey != topKey {
		match = model.Match{Allowed: false, Reason: MatchCrossOrigin}
	}
	needle := strings.ToLower(strings.TrimSpace(q.Q))

	var (
		rows    []model.Identity
		refs    map[string]*model.AliasRef
		hasMore bool
	)
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		switch {
		case needle != "" || (q.Deleted && hostKey != ""):
			rows, err = store.ListIdentities(ctx, tx, q.Deleted)
		case hostKey != "":
			rows, err = s.rowsForHost(ctx, tx, hostKey)
		default:
			rows, hasMore, err = s.pageRows(ctx, tx, q.Deleted, q.Favorite, q.Cursor, limit)
		}
		if err != nil {
			return err
		}
		refs, err = store.IdentityAliasRefs(ctx, tx)
		return err
	})
	if err != nil {
		return nil, "", err
	}

	var filtered []model.IdentityItem
	for i := range rows {
		it := &rows[i]
		if q.Favorite != nil && it.Favorite != *q.Favorite {
			continue
		}
		p, err := s.decrypt(it)
		if err != nil {
			if errors.Is(err, vault.ErrLocked) {
				return nil, "", err
			}
			s.log.Warn("identity: skipping undecryptable row", "id", it.ID, "err", err)
			continue
		}
		if hostKey != "" && !containsKey(vault.SiteKeys(p.sites), hostKey) {
			continue
		}
		if needle != "" && !matchesQuery(p, needle) {
			continue
		}
		filtered = append(filtered, model.IdentityItem{
			ID: it.ID, Label: p.label, Sites: nonNil(p.sites), Favorite: it.Favorite, IsDefault: it.IsDefault,
			HasPassword: p.password != "", HasTOTP: p.totpURI != "", Username: p.username,
			Alias: refs[it.ID], CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt, DeletedAt: it.DeletedAt,
			Match: match,
		})
	}
	if hostKey == "" && needle == "" {
		// Already one page from SQL. The next cursor is the last row of the
		// page whether or not it decrypted, so a skipped row cannot stall
		// the walk.
		next := ""
		if hasMore && len(rows) > 0 {
			next = rows[len(rows)-1].ID
		}
		if filtered == nil {
			filtered = []model.IdentityItem{}
		}
		return filtered, next, nil
	}
	return pageItems(filtered, q.Cursor, limit)
}

// pageItems applies the cursor and limit to an in-memory list in list order.
// An unknown cursor starts over.
func pageItems(filtered []model.IdentityItem, cursor string, limit int) ([]model.IdentityItem, string, error) {
	start := 0
	if cursor != "" {
		for i, item := range filtered {
			if item.ID == cursor {
				start = i + 1
				break
			}
		}
	}
	if start >= len(filtered) {
		return []model.IdentityItem{}, "", nil
	}
	end := start + limit
	next := ""
	if end < len(filtered) {
		next = filtered[end-1].ID
	} else {
		end = len(filtered)
	}
	return filtered[start:end], next, nil
}

// pageRows returns one page of identity rows in list order (created_at
// DESC, id) after cursor, with the trash and favorite filters applied in
// SQL. hasMore reports whether a row follows the page. An unknown cursor
// starts over. The vault is not consulted, so the caller sees ErrLocked
// from decrypt as before.
func (s *Service) pageRows(ctx context.Context, tx *sql.Tx, deleted bool, favorite *bool, cursor string, limit int) ([]model.Identity, bool, error) {
	where := "deleted_at IS NULL"
	if deleted {
		where = "deleted_at IS NOT NULL"
	}
	var args []any
	if favorite != nil {
		where += " AND favorite = ?"
		args = append(args, store.Bool(*favorite))
	}
	if cursor != "" {
		var created int64
		err := tx.QueryRowContext(ctx, "SELECT created_at FROM identity WHERE id = ?", cursor).Scan(&created)
		switch {
		case err == nil:
			where += " AND (created_at < ? OR (created_at = ? AND id > ?))"
			args = append(args, created, created, cursor)
		case errors.Is(err, sql.ErrNoRows):
			// Unknown cursor: start over.
		default:
			return nil, false, fmt.Errorf("identity: list cursor: %w", err)
		}
	}
	args = append(args, limit+1)
	rs, err := tx.QueryContext(ctx, "SELECT id FROM identity WHERE "+where+" ORDER BY created_at DESC, id LIMIT ?", args...)
	if err != nil {
		return nil, false, fmt.Errorf("identity: list page: %w", err)
	}
	var ids []string
	for rs.Next() {
		var id string
		if err := rs.Scan(&id); err != nil {
			rs.Close()
			return nil, false, fmt.Errorf("identity: list page: %w", err)
		}
		ids = append(ids, id)
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, false, fmt.Errorf("identity: list page: %w", err)
	}
	hasMore := len(ids) > limit
	if hasMore {
		ids = ids[:limit]
	}
	rows, err := s.rowsByID(ctx, tx, ids)
	return rows, hasMore, err
}

// rowsForHost returns the live identity rows the vault site index maps to
// hostKey, in list order. While locked the index is empty, so ErrLocked is
// returned instead of an empty page.
func (s *Service) rowsForHost(ctx context.Context, tx *sql.Tx, hostKey string) ([]model.Identity, error) {
	if s.v.Locked() {
		return nil, vault.ErrLocked
	}
	rows, err := s.rowsByID(ctx, tx, s.v.SiteLookup(hostKey))
	if err != nil {
		return nil, err
	}
	live := rows[:0]
	for _, it := range rows {
		if it.DeletedAt == 0 {
			live = append(live, it)
		}
	}
	sort.SliceStable(live, func(i, j int) bool {
		if live[i].CreatedAt != live[j].CreatedAt {
			return live[i].CreatedAt > live[j].CreatedAt
		}
		return live[i].ID < live[j].ID
	})
	return live, nil
}

// rowsByID loads the given identities in the given order, skipping ids that
// no longer exist (purged between the index read and the query).
func (s *Service) rowsByID(ctx context.Context, tx *sql.Tx, ids []string) ([]model.Identity, error) {
	rows := make([]model.Identity, 0, len(ids))
	for _, id := range ids {
		it, err := store.GetIdentity(ctx, tx, id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, err
		}
		rows = append(rows, *it)
	}
	return rows, nil
}

func containsKey(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

func matchesQuery(p *plain, needle string) bool {
	if strings.Contains(strings.ToLower(p.label), needle) || strings.Contains(strings.ToLower(p.username), needle) {
		return true
	}
	for _, site := range p.sites {
		if strings.Contains(strings.ToLower(site), needle) {
			return true
		}
	}
	return false
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Get returns the full identity, deleted or not (the trash shows it).
func (s *Service) Get(ctx context.Context, id string) (*model.IdentityDetail, error) {
	var d *model.IdentityDetail
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		d, err = s.detail(ctx, tx, id)
		return err
	})
	return d, err
}

// detail builds the IdentityDetail inside q.
func (s *Service) detail(ctx context.Context, q store.Querier, id string) (*model.IdentityDetail, error) {
	it, p, err := s.load(ctx, q, id)
	if err != nil {
		return nil, err
	}
	ref, err := store.IdentityAliasRef(ctx, q, id)
	if err != nil {
		return nil, err
	}
	fields, err := s.fields(ctx, q, id)
	if err != nil {
		return nil, err
	}
	hist := make([]model.PasswordHistoryEntry, 0, len(p.history))
	for _, h := range p.history {
		hist = append(hist, model.PasswordHistoryEntry{Password: h.P, ReplacedAt: h.ReplacedAt})
	}
	return &model.IdentityDetail{
		ID: it.ID, Label: p.label, Sites: nonNil(p.sites), Username: p.username, Password: p.password,
		TOTP: totpInfo(p.totpURI), Notes: p.notes, Favorite: it.Favorite, IsDefault: it.IsDefault,
		Alias: ref, Fields: fields, PasswordHistory: hist,
		CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt, DeletedAt: it.DeletedAt,
	}, nil
}

// Create stores a new identity. want selects what to generate: "username"
// and "password" are generated here (password_options or the password_*
// settings), "email" is left to the alias service which the handler calls
// next with req.DomainID, req.AliasFormat and req.DestinationID. The label
// defaults to the host's registrable domain. The result carries the
// generated plaintext values and Alias nil. Create works while the vault is
// locked (the row is written M class) so catch-all auto-create can use it.
func (s *Service) Create(ctx context.Context, req model.IdentityCreate) (*model.IdentityDetail, error) {
	fields := map[string]string{}
	for _, w := range req.Want {
		switch w {
		case WantEmail, WantUsername, WantPassword:
		default:
			fields["want"] = fmt.Sprintf("unknown value %q", w)
		}
	}
	label := strings.TrimSpace(req.Label)
	if err := checkLen("label", label, MaxLabel); err != nil {
		return nil, err
	}
	sites := append([]string(nil), req.Sites...)
	if strings.TrimSpace(req.Host) != "" {
		sites = append([]string{req.Host}, sites...)
	}
	sites, err := normalizeSites(sites)
	if err != nil {
		return nil, err
	}
	if label == "" {
		switch {
		case req.Host != "" && vault.SiteKey(req.Host) != "":
			label = vault.SiteKey(req.Host)
		case len(sites) > 0:
			label = vault.SiteKey(sites[0])
		default:
			label = "New identity"
		}
	}
	if len(fields) > 0 {
		return nil, model.Invalid(fields)
	}
	p := &plain{label: label, sites: sites}
	for _, w := range req.Want {
		switch w {
		case WantUsername:
			p.username = gen.Username()
		case WantPassword:
			opts := s.passwordOptions(ctx, req.PasswordOptions)
			p.password, err = gen.Password(opts)
			if err != nil {
				return nil, invalidOptions(err)
			}
		}
	}
	now := s.now()
	it := &model.Identity{ID: ids.New(), CreatedAt: now, UpdatedAt: now}
	if err := s.encrypt(it, p); err != nil {
		return nil, err
	}
	if err := s.st.Tx(ctx, func(tx *sql.Tx) error { return store.InsertIdentity(ctx, tx, it) }); err != nil {
		return nil, err
	}
	s.indexSites(it.ID, p.sites)
	// Built from the values in hand rather than read back, so Create also
	// works while the vault is locked (label and sites are then M class, the
	// catch-all auto-create path of section 7.4).
	return &model.IdentityDetail{
		ID: it.ID, Label: p.label, Sites: nonNil(p.sites), Username: p.username, Password: p.password,
		Fields: []model.FieldView{}, PasswordHistory: []model.PasswordHistoryEntry{},
		CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
	}, nil
}

// passwordOptions returns opts, or the password_length and password_symbols
// settings when opts is nil.
func (s *Service) passwordOptions(ctx context.Context, opts *model.PasswordOptions) model.PasswordOptions {
	if opts != nil {
		return *opts
	}
	d := gen.DefaultPasswordOptions()
	if v, ok, _ := store.GetSetting(ctx, s.st.DB, model.SettingPasswordLength); ok {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n >= gen.MinPasswordLength && n <= gen.MaxPasswordLength {
			d.Length = n
		}
	}
	if v, ok, _ := store.GetSetting(ctx, s.st.DB, model.SettingPasswordSymbols); ok && v == "0" {
		d.Symbols, d.MinSymbols = false, 0
	}
	return d
}

func invalidOptions(err error) error {
	if errors.Is(err, gen.ErrOptions) {
		return model.Invalid(map[string]string{"options": strings.TrimPrefix(err.Error(), "gen: invalid options: ")})
	}
	return err
}

// Update applies a partial patch. A new password pushes the old one onto
// the history (max 5); a sites change updates the site index; is_default
// true moves the single default flag here.
func (s *Service) Update(ctx context.Context, id string, patch model.IdentityPatch) (*model.IdentityDetail, error) {
	var newSites []string
	if patch.Sites != nil {
		var err error
		newSites, err = normalizeSites(*patch.Sites)
		if err != nil {
			return nil, err
		}
	}
	if patch.Label != nil {
		if strings.TrimSpace(*patch.Label) == "" {
			return nil, model.Invalid(map[string]string{"label": "must not be empty"})
		}
		if err := checkLen("label", *patch.Label, MaxLabel); err != nil {
			return nil, err
		}
	}
	if patch.Username != nil {
		if err := checkLen("username", *patch.Username, MaxText); err != nil {
			return nil, err
		}
	}
	if patch.Password != nil {
		if err := checkLen("password", *patch.Password, MaxText); err != nil {
			return nil, err
		}
	}
	if patch.Notes != nil {
		if err := checkLen("notes", *patch.Notes, MaxNotes); err != nil {
			return nil, err
		}
	}
	var sitesChanged bool
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		it, p, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		if patch.Label != nil {
			p.label = strings.TrimSpace(*patch.Label)
		}
		if patch.Sites != nil {
			p.sites = newSites
			sitesChanged = true
		}
		if patch.Username != nil {
			p.username = *patch.Username
		}
		if patch.Password != nil && *patch.Password != p.password {
			p.pushHistory(s.now())
			p.password = *patch.Password
		}
		if patch.Notes != nil {
			p.notes = *patch.Notes
		}
		if patch.Favorite != nil {
			it.Favorite = *patch.Favorite
		}
		if patch.IsDefault != nil {
			if *patch.IsDefault && !it.IsDefault {
				if it.DeletedAt != 0 {
					return model.Conflict("deleted", "A deleted identity cannot be the default.")
				}
				if err := store.ClearDefaultIdentity(ctx, tx); err != nil {
					return err
				}
			}
			it.IsDefault = *patch.IsDefault
		}
		return s.save(ctx, tx, it, p)
	})
	if err != nil {
		return nil, err
	}
	if sitesChanged {
		s.indexSites(id, newSites)
	}
	return s.Get(ctx, id)
}

// Delete soft deletes (deleted_at now, purge_after now + 30 days, default
// flag dropped) or, with purge, burns the identity's alias addresses and
// removes the row with its fields and aliases. The alias status and backend
// update belong to the alias service, which the handler calls alongside.
// Soft deleting an already deleted identity is a no-op.
func (s *Service) Delete(ctx context.Context, id string, purge bool) error {
	now := s.now()
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		it, err := store.GetIdentity(ctx, tx, id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return model.NotFound("identity")
			}
			return err
		}
		if purge {
			if err := store.BurnIdentityAliases(ctx, tx, id, now); err != nil {
				return err
			}
			return store.DeleteIdentity(ctx, tx, id)
		}
		if it.DeletedAt != 0 {
			return nil
		}
		return store.SoftDeleteIdentity(ctx, tx, id, now, now+int64(PurgeAfter/time.Second))
	})
	if err != nil {
		return err
	}
	s.v.SiteSet(id, nil)
	return nil
}

// Restore clears the soft delete and puts the sites back in the index. The
// alias restore is the alias service's part. Restoring a live identity is a
// no-op.
func (s *Service) Restore(ctx context.Context, id string) (*model.IdentityDetail, error) {
	var sites []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		it, p, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		sites = p.sites
		if it.DeletedAt == 0 {
			return nil
		}
		return store.RestoreIdentity(ctx, tx, id, s.now())
	})
	if err != nil {
		return nil, err
	}
	s.indexSites(id, sites)
	return s.Get(ctx, id)
}

// Purge removes every soft deleted identity whose window has passed and
// returns how many were removed (the purge job calls it).
func (s *Service) Purge(ctx context.Context) (int, error) {
	due, err := store.IdentitiesDueForPurge(ctx, s.st.DB, s.now())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range due {
		if err := s.Delete(ctx, id, true); err != nil {
			if errors.Is(err, model.ErrNotFound) {
				continue
			}
			return n, err
		}
		n++
	}
	return n, nil
}
