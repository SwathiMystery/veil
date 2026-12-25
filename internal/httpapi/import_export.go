package httpapi

// Import and export of docs/SPEC.md section 6. The upload is staged V class
// in import_upload between preview and commit (the expire job drops rows
// older than 24 hours). Export re-checks the master password first, so a
// hijacked session cannot dump the vault (section 4.4).

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/importer"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/version"
)

func init() { Register(AreaFunc(registerImportExport)) }

// registerImportExport registers this file's routes.
func registerImportExport(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "POST /v1/import", S|C|U, importPreview(d))
	Handle(mux, d, "POST /v1/import/commit", S|C|U, importCommit(d))
	Handle(mux, d, "POST /v1/export", S|C|U, exportVault(d))
}

// Audit events of this area.
const (
	eventImport = "import"
	eventExport = "export"
)

// importTable and importCol name the staging row for the AAD.
const (
	importTable = "import_upload"
	importCol   = "data_enc"
	// multipartSlack is the room left for field headers around the file.
	multipartSlack = 64 << 10
)

// Export formats.
const (
	exportJSON = "json"
	exportCSV  = "csv"
)

// exportCSVHeader is the generic layout the importer's synonym table maps
// straight back, so a CSV export round trips.
var exportCSVHeader = []string{"label", "sites", "username", "email", "password", "notes", "totp", "favorite", "created_at"}

func errNoStore() error { return errors.New("httpapi: no store configured") }

// importPreview is POST /v1/import.
func importPreview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Store == nil {
			WriteError(w, errNoStore())
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, importer.MaxBytes+multipartSlack)
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				WriteError(w, model.Invalid(map[string]string{"file": "the file is too large"}))
				return
			}
			WriteError(w, model.BadRequest("Send the CSV as multipart form data in the field named file."))
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		data, err := readUpload(r)
		if err != nil {
			WriteError(w, err)
			return
		}
		hint, err := importer.ParseFormat(strings.TrimSpace(r.FormValue("format")))
		if err != nil {
			WriteError(w, model.Invalid(map[string]string{"format": "unknown format"}))
			return
		}
		sniffed, err := importer.Sniff(data, hint)
		if err != nil {
			WriteError(w, model.Invalid(map[string]string{"file": strings.TrimPrefix(err.Error(), "importer: ")}))
			return
		}
		ctx := r.Context()
		id := ids.New()
		blob, err := d.Vault.Enc(importTable, id, importCol, data)
		if err != nil {
			WriteError(w, err)
			return
		}
		if _, err := d.Store.DB.ExecContext(ctx, `INSERT INTO import_upload (id, data_enc, created_at) VALUES (?, ?, ?)`, id, blob, time.Now().Unix()); err != nil {
			WriteError(w, fmt.Errorf("stage upload: %w", err))
			return
		}
		WriteJSON(w, http.StatusOK, sniffed.Preview(id))
	}
}

// readUpload returns the bytes of the multipart field "file".
func readUpload(r *http.Request) ([]byte, error) {
	f, _, err := r.FormFile("file")
	if err != nil {
		if errors.Is(err, http.ErrMissingFile) {
			return nil, model.Invalid(map[string]string{"file": "required"})
		}
		return nil, model.BadRequest("The file field could not be read.")
	}
	defer f.Close()
	return readFilePart(f)
}

func readFilePart(f multipart.File) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, importer.MaxBytes+1))
	if err != nil {
		return nil, model.BadRequest("The file could not be read.")
	}
	if len(data) > importer.MaxBytes {
		return nil, model.Invalid(map[string]string{"file": "the file is too large"})
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, model.Invalid(map[string]string{"file": "the file is empty"})
	}
	return data, nil
}

// loadUpload decrypts a staged upload.
func loadUpload(ctx context.Context, d Deps, id string) ([]byte, error) {
	var blob []byte
	err := d.Store.DB.QueryRowContext(ctx, `SELECT data_enc FROM import_upload WHERE id = ?`, id).Scan(&blob)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.NotFound("upload")
		}
		return nil, err
	}
	return d.Vault.Dec(importTable, id, importCol, blob)
}

// importCommit is POST /v1/import/commit.
func importCommit(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			UploadID     string           `json:"upload_id"`
			Mapping      importer.Mapping `json:"mapping"`
			ExtraColumns string           `json:"extra_columns"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		fields := map[string]string{}
		if !ids.Valid(body.UploadID) {
			fields["upload_id"] = "required"
		}
		mode := importer.ExtraMode(body.ExtraColumns)
		if mode == "" {
			mode = importer.ExtraToNotes
		}
		if mode != importer.ExtraToNotes && mode != importer.ExtraIgnore {
			fields["extra_columns"] = "must be notes or ignore"
		}
		if len(fields) > 0 {
			WriteError(w, model.Invalid(fields))
			return
		}
		if d.Store == nil {
			WriteError(w, errNoStore())
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		ctx := r.Context()
		data, err := loadUpload(ctx, d, body.UploadID)
		if err != nil {
			WriteError(w, err)
			return
		}
		parsed, err := importer.Parse(data)
		if err != nil {
			WriteError(w, model.Invalid(map[string]string{"file": strings.TrimPrefix(err.Error(), "importer: ")}))
			return
		}
		if body.Mapping == nil {
			body.Mapping = importer.SuggestMapping(parsed.Format, parsed.Columns)
		}
		if err := body.Mapping.Validate(parsed.Columns); err != nil {
			WriteError(w, err)
			return
		}
		records, rowErrs := importer.Apply(parsed, body.Mapping, mode)
		result := importer.NewResult()
		for _, re := range rowErrs {
			result.AddError(re.Row, re.Reason)
		}
		for _, rec := range records {
			if err := importRecord(ctx, d, rec); err != nil {
				result.AddError(rec.Row, errorText(err))
				continue
			}
			result.Created++
		}
		if _, err := d.Store.DB.ExecContext(ctx, `DELETE FROM import_upload WHERE id = ?`, body.UploadID); err != nil && d.Logger != nil {
			d.Logger.Warn("import: drop upload", "id", body.UploadID, "err", err)
		}
		logEvent(ctx, d, eventImport, fmt.Sprintf("format %s created %d skipped %d", parsed.Format, result.Created, result.Skipped))
		WriteJSON(w, http.StatusOK, result)
	}
}

// importRecord creates one identity from a record: create, patch the
// imported values, enroll TOTP. A failure after creation removes the row so
// a retry does not duplicate it.
func importRecord(ctx context.Context, d Deps, rec importer.Record) error {
	det, err := d.Identity.Create(ctx, rec.Create())
	if err != nil {
		return err
	}
	if _, err := d.Identity.Update(ctx, det.ID, rec.Patch()); err != nil {
		_ = d.Identity.Delete(ctx, det.ID, true)
		return err
	}
	if ts := rec.TOTPSet(); ts != nil {
		if _, err := d.Identity.SetTOTP(ctx, det.ID, *ts); err != nil {
			_ = d.Identity.Delete(ctx, det.ID, true)
			return fmt.Errorf("totp: %w", err)
		}
	}
	return nil
}

// errorText renders a service error for the import result without leaking
// internals: model errors by message and fields, others generically.
func errorText(err error) string {
	var me *model.Error
	if errors.As(err, &me) {
		if len(me.Fields) == 0 {
			return me.Message
		}
		parts := make([]string, 0, len(me.Fields))
		for k, v := range me.Fields {
			parts = append(parts, k+": "+v)
		}
		sortStrings(parts)
		return strings.Join(parts, "; ")
	}
	var prefix string
	if strings.HasPrefix(err.Error(), "totp: ") {
		prefix = "totp: "
	}
	return prefix + "could not be stored"
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// exportDocument is the JSON export shape.
type exportDocument struct {
	Format     string                 `json:"format"`
	Version    string                 `json:"version"`
	ExportedAt int64                  `json:"exported_at"`
	InstanceID string                 `json:"instance_id"`
	Identities []model.IdentityDetail `json:"identities"`
	Messages   []*model.MessageDetail `json:"messages,omitempty"`
}

// exportVault is POST /v1/export.
func exportVault(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Password        string `json:"password"`
			Format          string `json:"format"`
			IncludeMessages bool   `json:"include_messages"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		fields := map[string]string{}
		if body.Password == "" {
			fields["password"] = "required"
		}
		if body.Format == "" {
			body.Format = exportJSON
		}
		if body.Format != exportJSON && body.Format != exportCSV {
			fields["format"] = "must be json or csv"
		}
		if len(fields) > 0 {
			WriteError(w, model.Invalid(fields))
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		ctx := r.Context()
		if err := d.Vault.VerifyPassword(ctx, []byte(body.Password)); err != nil {
			WriteError(w, mapVaultErr(err, "password"))
			return
		}
		identities, err := allIdentities(ctx, d)
		if err != nil {
			WriteError(w, err)
			return
		}
		now := time.Now()
		name := "veil-export-" + now.UTC().Format("20060102-150405") + "." + body.Format
		var out []byte
		switch body.Format {
		case exportCSV:
			out, err = exportCSVBytes(identities)
		default:
			doc := exportDocument{
				Format:     "veil",
				Version:    version.Version,
				ExportedAt: now.Unix(),
				InstanceID: metaGet(ctx, d, model.MetaInstanceID),
				Identities: identities,
			}
			if body.IncludeMessages {
				if d.Mail == nil {
					WriteError(w, errNoMail)
					return
				}
				doc.Messages, err = allMessages(ctx, d)
				if err != nil {
					WriteError(w, err)
					return
				}
			}
			out, err = json.MarshalIndent(doc, "", "  ")
		}
		if err != nil {
			WriteError(w, err)
			return
		}
		logEvent(ctx, d, eventExport, fmt.Sprintf("format %s identities %d messages %t", body.Format, len(identities), body.IncludeMessages))
		ct := "application/json; charset=utf-8"
		if body.Format == exportCSV {
			ct = "text/csv; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	}
}

// allIdentities walks every page of live and deleted identities and loads
// the full detail of each.
func allIdentities(ctx context.Context, d Deps) ([]model.IdentityDetail, error) {
	out := []model.IdentityDetail{}
	for _, deleted := range []bool{false, true} {
		cursor := ""
		for {
			items, next, err := d.Identity.List(ctx, model.IdentityQuery{Deleted: deleted, Limit: MaxLimit, Cursor: cursor})
			if err != nil {
				return nil, err
			}
			for _, it := range items {
				det, err := d.Identity.Get(ctx, it.ID)
				if err != nil {
					return nil, err
				}
				if det.Sites == nil {
					det.Sites = []string{}
				}
				if det.Fields == nil {
					det.Fields = []model.FieldView{}
				}
				if det.PasswordHistory == nil {
					det.PasswordHistory = []model.PasswordHistoryEntry{}
				}
				out = append(out, *det)
			}
			if next == "" || len(items) == 0 || next == cursor {
				break
			}
			cursor = next
		}
	}
	return out, nil
}

// allMessages walks every page of the inbox and loads each message's
// detail (headers and text; attachments are described, not included).
func allMessages(ctx context.Context, d Deps) ([]*model.MessageDetail, error) {
	out := []*model.MessageDetail{}
	cursor := ""
	for {
		items, next, err := d.Mail.Messages(ctx, model.MessageQuery{Limit: MaxLimit, Cursor: cursor})
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			det, err := d.Mail.Message(ctx, it.ID)
			if err != nil {
				if errors.Is(err, model.ErrNotFound) {
					continue
				}
				return nil, err
			}
			out = append(out, det)
		}
		if next == "" || len(items) == 0 || next == cursor {
			break
		}
		cursor = next
	}
	return out, nil
}

// exportCSVBytes renders the generic CSV layout.
func exportCSVBytes(identities []model.IdentityDetail) ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	if err := cw.Write(exportCSVHeader); err != nil {
		return nil, err
	}
	for _, det := range identities {
		email := ""
		if det.Alias != nil {
			email = det.Alias.Address
		}
		totp := ""
		if det.TOTP != nil {
			totp = det.TOTP.URI
		}
		fav := "0"
		if det.Favorite {
			fav = "1"
		}
		row := []string{
			csvSafe(det.Label), csvSafe(strings.Join(det.Sites, " ")), csvSafe(det.Username), email,
			csvSafe(det.Password), csvSafe(det.Notes), totp, fav, time.Unix(det.CreatedAt, 0).UTC().Format("2006-01-02"),
		}
		if err := cw.Write(row); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

// csvSafe neutralises spreadsheet formula injection: a cell starting with
// =, +, - or @ gets a leading apostrophe, as every password manager export
// does.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
