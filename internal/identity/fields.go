package identity

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// fieldKinds are the CHECK values of custom_field.kind.
var fieldKinds = map[string]bool{
	model.FieldText: true, model.FieldNote: true, model.FieldAddress: true, model.FieldDate: true, model.FieldURL: true,
}

// validateFieldValue applies the per kind rule: dates must match DateRe,
// everything is bounded by MaxNotes (note) or MaxText.
func validateFieldValue(kind, value string) error {
	max := MaxText
	if kind == model.FieldNote || kind == model.FieldAddress {
		max = MaxNotes
	}
	if err := checkLen("value", value, max); err != nil {
		return err
	}
	if kind == model.FieldDate && !DateRe.MatchString(value) {
		return model.Invalid(map[string]string{"value": "date must be YYYY-MM-DD"})
	}
	return nil
}

// fieldView decrypts one custom field row.
func (s *Service) fieldView(f *model.CustomField) (*model.FieldView, error) {
	label, err := s.v.DecString("custom_field", f.ID, "label_enc", f.LabelEnc)
	if err != nil {
		return nil, err
	}
	value, err := s.v.DecString("custom_field", f.ID, "value_enc", f.ValueEnc)
	if err != nil {
		return nil, err
	}
	return &model.FieldView{ID: f.ID, Kind: f.Kind, Label: label, Value: value, Sensitive: f.Sensitive, Position: int(f.Position)}, nil
}

// fields lists and decrypts the identity's custom fields inside q.
func (s *Service) fields(ctx context.Context, q store.Querier, identityID string) ([]model.FieldView, error) {
	rows, err := store.ListFields(ctx, q, identityID)
	if err != nil {
		return nil, err
	}
	out := make([]model.FieldView, 0, len(rows))
	for i := range rows {
		fv, err := s.fieldView(&rows[i])
		if err != nil {
			return nil, err
		}
		out = append(out, *fv)
	}
	return out, nil
}

// Fields returns the custom fields of an identity in position order.
func (s *Service) Fields(ctx context.Context, id string) ([]model.FieldView, error) {
	var out []model.FieldView
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		if _, err := store.GetIdentity(ctx, tx, id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return model.NotFound("identity")
			}
			return err
		}
		var err error
		out, err = s.fields(ctx, tx, id)
		return err
	})
	return out, err
}

// AddField appends a custom field. kind must be text, note, address, date
// or url; label must not be empty; a date value must match YYYY-MM-DD.
func (s *Service) AddField(ctx context.Context, id string, in model.FieldInput) (*model.FieldView, error) {
	fields := map[string]string{}
	if !fieldKinds[in.Kind] {
		fields["kind"] = "must be one of text, note, address, date, url"
	}
	label := strings.TrimSpace(in.Label)
	if label == "" {
		fields["label"] = "must not be empty"
	} else if len(label) > MaxLabel {
		fields["label"] = "too long"
	}
	if len(fields) > 0 {
		return nil, model.Invalid(fields)
	}
	if err := validateFieldValue(in.Kind, in.Value); err != nil {
		return nil, err
	}
	now := s.now()
	f := &model.CustomField{ID: ids.New(), IdentityID: id, Kind: in.Kind, Sensitive: in.Sensitive, CreatedAt: now, UpdatedAt: now}
	var err error
	if f.LabelEnc, err = s.v.EncString("custom_field", f.ID, "label_enc", label); err != nil {
		return nil, err
	}
	if f.ValueEnc, err = s.v.EncString("custom_field", f.ID, "value_enc", in.Value); err != nil {
		return nil, err
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		it, err := store.GetIdentity(ctx, tx, id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return model.NotFound("identity")
			}
			return err
		}
		if f.Position, err = store.NextFieldPosition(ctx, tx, it.ID); err != nil {
			return err
		}
		return store.InsertField(ctx, tx, f)
	})
	if err != nil {
		return nil, err
	}
	return &model.FieldView{ID: f.ID, Kind: f.Kind, Label: label, Value: in.Value, Sensitive: f.Sensitive, Position: int(f.Position)}, nil
}

// UpdateField patches label, value, sensitive or position of a field.
func (s *Service) UpdateField(ctx context.Context, fieldID string, patch model.FieldPatch) (*model.FieldView, error) {
	if patch.Label != nil {
		if strings.TrimSpace(*patch.Label) == "" {
			return nil, model.Invalid(map[string]string{"label": "must not be empty"})
		}
		if err := checkLen("label", *patch.Label, MaxLabel); err != nil {
			return nil, err
		}
	}
	if patch.Position != nil && *patch.Position < 0 {
		return nil, model.Invalid(map[string]string{"position": "must not be negative"})
	}
	var view *model.FieldView
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		f, err := store.GetField(ctx, tx, fieldID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return model.NotFound("field")
			}
			return err
		}
		cur, err := s.fieldView(f)
		if err != nil {
			return err
		}
		if patch.Label != nil {
			cur.Label = strings.TrimSpace(*patch.Label)
			if f.LabelEnc, err = s.v.EncString("custom_field", f.ID, "label_enc", cur.Label); err != nil {
				return err
			}
		}
		if patch.Value != nil {
			if err := validateFieldValue(f.Kind, *patch.Value); err != nil {
				return err
			}
			cur.Value = *patch.Value
			if f.ValueEnc, err = s.v.EncString("custom_field", f.ID, "value_enc", cur.Value); err != nil {
				return err
			}
		}
		if patch.Sensitive != nil {
			f.Sensitive, cur.Sensitive = *patch.Sensitive, *patch.Sensitive
		}
		if patch.Position != nil {
			f.Position, cur.Position = int64(*patch.Position), *patch.Position
		}
		f.UpdatedAt = s.now()
		if err := store.UpdateField(ctx, tx, f); err != nil {
			return err
		}
		view = cur
		return nil
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

// DeleteField removes a custom field.
func (s *Service) DeleteField(ctx context.Context, fieldID string) error {
	err := store.DeleteField(ctx, s.st.DB, fieldID)
	if errors.Is(err, sql.ErrNoRows) {
		return model.NotFound("field")
	}
	return err
}
