// Package importer turns a CSV export from another password or identity
// manager into identity records (docs/SPEC.md section 6, POST /v1/import and
// POST /v1/import/commit; section 11 screen 9, Import).
//
// The flow has two halves. Sniff parses the upload, detects the source
// format from its header, proposes a column mapping and returns the first
// rows as a preview. The handler stores the raw bytes (V class, table
// import_upload) and shows the preview. On commit the handler parses the
// same bytes again with Parse, applies the mapping the user confirmed with
// Apply and creates one identity per Record.
//
// R1 recognises generic and bitwarden exports (docs/SCOPE_R1.md).
// Anything else is treated as generic: column names are matched against a
// synonym table and the user corrects the rest on the mapping screen.
// Everything is stdlib.
package importer

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SwathiMystery/veil/internal/model"
)

// Format is a recognised export source.
type Format string

// Recognised formats. The deferred ones (onepassword, chrome, lastpass) are
// listed so the CLI --format flag and the API enum stay stable; they sniff
// as generic in R1.
const (
	FormatGeneric     Format = "generic"
	FormatBitwarden   Format = "bitwarden"
	FormatOnePassword Format = "onepassword"
	FormatChrome      Format = "chrome"
	FormatLastPass    Format = "lastpass"
)

// Formats lists every format name the API and CLI accept, including the
// deferred ones, in display order.
var Formats = []Format{FormatGeneric, FormatBitwarden, FormatOnePassword, FormatChrome, FormatLastPass}

// Supported reports whether f has a dedicated detector and column map in
// this release. Unsupported formats are parsed as generic.
func Supported(f Format) bool {
	switch f {
	case FormatGeneric, FormatBitwarden:
		return true
	}
	return false
}

// ParseFormat validates a format name from the API or the CLI. "" and
// "auto" mean detect.
func ParseFormat(s string) (Format, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "auto" {
		return "", nil
	}
	for _, f := range Formats {
		if string(f) == s {
			return f, nil
		}
	}
	return "", fmt.Errorf("importer: unknown format %q", s)
}

// Target fields a column can map to. These are the keys of the
// suggested_mapping object in the POST /v1/import response and of the
// mapping object in POST /v1/import/commit.
const (
	TargetLabel    = "label"
	TargetSites    = "sites"
	TargetUsername = "username"
	TargetEmail    = "email"
	TargetPassword = "password"
	TargetNotes    = "notes"
	TargetTOTP     = "totp"
	TargetFavorite = "favorite"
)

// Targets lists the mapping keys in the order section 6 names them.
var Targets = []string{TargetLabel, TargetSites, TargetUsername, TargetEmail, TargetPassword, TargetNotes, TargetTOTP, TargetFavorite}

// Mapping maps a target field to the source column name that fills it. A
// missing or empty entry leaves the target empty for every row.
type Mapping map[string]string

// ExtraMode says what happens to columns no target claims.
type ExtraMode string

// Extra column modes of POST /v1/import/commit.
const (
	ExtraToNotes ExtraMode = "notes"
	ExtraIgnore  ExtraMode = "ignore"
)

// Size limits. MaxBytes bounds the multipart upload the handler accepts,
// MaxRows and MaxColumns bound the parse.
const (
	MaxBytes   = 16 << 20
	MaxRows    = 50000
	MaxColumns = 200
	// PreviewRows is how many data rows Sniff returns for the preview.
	PreviewRows = 5
)

// Errors returned by Parse and Sniff. They are plain errors; the handler
// wraps them as 422 invalid on the "file" field.
var (
	ErrEmpty      = errors.New("importer: the file is empty")
	ErrNoHeader   = errors.New("importer: the first row has no column names")
	ErrTooLarge   = errors.New("importer: the file is too large")
	ErrTooManyRow = errors.New("importer: the file has too many rows")
	ErrNotCSV     = errors.New("importer: the file is not a CSV text file")
)

// Parsed is the tabular view of an upload: header names and data rows. Rows
// are aligned to Columns (short rows are padded with "", long rows are cut).
type Parsed struct {
	Format  Format
	Columns []string
	Rows    [][]string
}

// Sniffed is the result of Sniff: the parsed table plus the proposal shown
// on the mapping screen.
type Sniffed struct {
	Parsed
	SuggestedMapping Mapping
}

// Preview is the JSON body of POST /v1/import (section 6). Rows is the
// total number of data rows and is additional to the spec shape.
type Preview struct {
	UploadID         string     `json:"upload_id"`
	DetectedFormat   Format     `json:"detected_format"`
	Columns          []string   `json:"columns"`
	Preview          [][]string `json:"preview"`
	SuggestedMapping Mapping    `json:"suggested_mapping"`
	Rows             int        `json:"rows"`
}

// Preview builds the API response for a staged upload. The preview holds
// the first PreviewRows data rows aligned to Columns.
func (s *Sniffed) Preview(uploadID string) Preview {
	n := len(s.Rows)
	if n > PreviewRows {
		n = PreviewRows
	}
	rows := make([][]string, 0, n)
	for _, r := range s.Rows[:n] {
		rows = append(rows, append([]string(nil), r...))
	}
	m := Mapping{}
	for _, t := range Targets {
		m[t] = s.SuggestedMapping[t]
	}
	return Preview{
		UploadID:         uploadID,
		DetectedFormat:   s.Format,
		Columns:          append([]string(nil), s.Columns...),
		Preview:          rows,
		SuggestedMapping: m,
		Rows:             len(s.Rows),
	}
}

// Sniff parses data, detects the format and proposes a mapping. hint, when
// not "", forces the format (the CLI --format flag); unsupported hints fall
// back to generic column matching but keep the name.
func Sniff(data []byte, hint Format) (*Sniffed, error) {
	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if hint != "" {
		p.Format = hint
	}
	return &Sniffed{Parsed: *p, SuggestedMapping: SuggestMapping(p.Format, p.Columns)}, nil
}

// Parse reads a CSV export: strips a UTF-8 BOM, sniffs the delimiter
// (comma, semicolon or tab) from the header line, accepts lazy quotes and
// ragged rows, drops blank rows, and detects the format from the header.
func Parse(data []byte) (*Parsed, error) {
	if len(data) > MaxBytes {
		return nil, ErrTooLarge
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrEmpty
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrNotCSV
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.Comma = sniffDelimiter(firstLine(data))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.TrimLeadingSpace = true
	r.ReuseRecord = false

	header, err := r.Read()
	if err != nil {
		if err == io.EOF {
			return nil, ErrEmpty
		}
		return nil, fmt.Errorf("importer: reading header: %w", err)
	}
	columns := make([]string, 0, len(header))
	named := 0
	for i, h := range header {
		h = cleanCell(h)
		if h == "" {
			h = fmt.Sprintf("column_%d", i+1)
		} else {
			named++
		}
		columns = append(columns, h)
	}
	if named == 0 {
		return nil, ErrNoHeader
	}
	if len(columns) > MaxColumns {
		return nil, fmt.Errorf("importer: %d columns, the limit is %d", len(columns), MaxColumns)
	}
	columns = dedupeColumns(columns)

	var rows [][]string
	line := 1
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		line++
		if err != nil {
			return nil, fmt.Errorf("importer: row %d: %w", line, err)
		}
		row := make([]string, len(columns))
		empty := true
		for i := range row {
			if i < len(rec) {
				row[i] = cleanCell(rec[i])
				if row[i] != "" {
					empty = false
				}
			}
		}
		if empty {
			continue
		}
		rows = append(rows, row)
		if len(rows) > MaxRows {
			return nil, ErrTooManyRow
		}
	}
	return &Parsed{Format: Detect(columns), Columns: columns, Rows: rows}, nil
}

func firstLine(data []byte) []byte {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		return data[:i]
	}
	return data
}

// sniffDelimiter picks the separator that appears most often in the header
// line, counting outside double quotes. Comma wins ties.
func sniffDelimiter(line []byte) rune {
	counts := map[rune]int{',': 0, ';': 0, '\t': 0}
	inQuote := false
	for _, b := range line {
		switch b {
		case '"':
			inQuote = !inQuote
		case ',', ';', '\t':
			if !inQuote {
				counts[rune(b)]++
			}
		}
	}
	best := ','
	for _, d := range []rune{';', '\t'} {
		if counts[d] > counts[best] {
			best = d
		}
	}
	return best
}

// cleanCell trims surrounding space and strips control characters other
// than tab and newline, which keeps notes intact and header names tidy.
func cleanCell(s string) string {
	s = strings.TrimSpace(s)
	if !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' }) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// dedupeColumns makes repeated header names unique ("url", "url_2") so a
// mapping can address each one.
func dedupeColumns(cols []string) []string {
	seen := map[string]int{}
	out := make([]string, len(cols))
	for i, c := range cols {
		key := strings.ToLower(c)
		n := seen[key]
		seen[key] = n + 1
		if n == 0 {
			out[i] = c
			continue
		}
		name := fmt.Sprintf("%s_%d", c, n+1)
		for seen[strings.ToLower(name)] > 0 {
			n++
			name = fmt.Sprintf("%s_%d", c, n+1)
		}
		seen[strings.ToLower(name)] = 1
		out[i] = name
	}
	return out
}

// norm reduces a column name to lowercase letters and digits so "Login
// URI", "login_uri" and "loginUri" compare equal.
func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hasAll(set map[string]bool, names ...string) bool {
	for _, n := range names {
		if !set[n] {
			return false
		}
	}
	return true
}

func hasAny(set map[string]bool, names ...string) bool {
	for _, n := range names {
		if set[n] {
			return true
		}
	}
	return false
}

// Detect names the source format from the header. Bitwarden's individual
// and organisation CSV exports carry login_username and login_password.
// Everything else is generic.
func Detect(columns []string) Format {
	set := map[string]bool{}
	for _, c := range columns {
		set[norm(c)] = true
	}
	if hasAll(set, "loginusername", "loginpassword") {
		return FormatBitwarden
	}
	return FormatGeneric
}

// synonyms maps a normalized column name to its target for generic files.
// Specific exports override entries through formatMaps.
var synonyms = map[string]string{
	"name": TargetLabel, "title": TargetLabel, "label": TargetLabel, "nickname": TargetLabel,
	"identity": TargetLabel, "identityname": TargetLabel, "account": TargetLabel, "accountname": TargetLabel,
	"service": TargetLabel, "sitename": TargetLabel, "item": TargetLabel, "itemname": TargetLabel,
	"displayname": TargetLabel, "company": TargetLabel,

	"url": TargetSites, "urls": TargetSites, "uri": TargetSites, "website": TargetSites, "websites": TargetSites,
	"websiteurl": TargetSites, "site": TargetSites, "sites": TargetSites, "siteurl": TargetSites,
	"domain": TargetSites, "hostname": TargetSites, "host": TargetSites, "loginuri": TargetSites,
	"web": TargetSites, "link": TargetSites, "address": TargetSites, "webaddress": TargetSites,

	"username": TargetUsername, "user": TargetUsername, "login": TargetUsername, "loginname": TargetUsername,
	"loginusername": TargetUsername, "userid": TargetUsername, "handle": TargetUsername, "account id": TargetUsername,

	"email": TargetEmail, "emailaddress": TargetEmail, "mail": TargetEmail, "alias": TargetEmail,
	"aliasaddress": TargetEmail, "maskedemail": TargetEmail, "emailalias": TargetEmail,

	"password": TargetPassword, "pass": TargetPassword, "pwd": TargetPassword, "passwd": TargetPassword,
	"loginpassword": TargetPassword, "secret": TargetPassword,

	"notes": TargetNotes, "note": TargetNotes, "comment": TargetNotes, "comments": TargetNotes,
	"memo": TargetNotes, "description": TargetNotes, "extra": TargetNotes, "remarks": TargetNotes,

	"totp": TargetTOTP, "logintotp": TargetTOTP, "otp": TargetTOTP, "otpauth": TargetTOTP, "otpauthuri": TargetTOTP,
	"totpsecret": TargetTOTP, "totpuri": TargetTOTP, "2fa": TargetTOTP, "twofactor": TargetTOTP,
	"authenticator": TargetTOTP, "mfa": TargetTOTP, "onetimepassword": TargetTOTP, "2fasecret": TargetTOTP,

	"favorite": TargetFavorite, "favourite": TargetFavorite, "fav": TargetFavorite, "favorited": TargetFavorite,
	"favourited": TargetFavorite, "starred": TargetFavorite, "star": TargetFavorite, "pinned": TargetFavorite,
	"isfavorite": TargetFavorite,
}

// formatMaps are the exact column names of a known export, by target.
// Each entry lists candidates in preference order.
var formatMaps = map[Format]map[string][]string{
	FormatBitwarden: {
		TargetLabel:    {"name"},
		TargetSites:    {"login_uri"},
		TargetUsername: {"login_username"},
		TargetPassword: {"login_password"},
		TargetNotes:    {"notes"},
		TargetTOTP:     {"login_totp"},
		TargetFavorite: {"favorite"},
	},
}

// ignoredColumns are export bookkeeping columns that never belong in notes.
var ignoredColumns = map[Format]map[string]bool{
	FormatBitwarden: {"type": true, "reprompt": true, "collections": true},
	FormatGeneric:   {},
}

// SuggestMapping proposes a mapping for the columns of a file in format f.
// Known formats use their exact names first; whatever is left is matched
// through the generic synonym table. Each column is claimed at most once
// and each target takes the first matching column.
func SuggestMapping(f Format, columns []string) Mapping {
	m := Mapping{}
	claimed := map[string]bool{}
	byNorm := map[string]string{}
	for _, c := range columns {
		if _, dup := byNorm[norm(c)]; !dup {
			byNorm[norm(c)] = c
		}
	}
	if exact, ok := formatMaps[f]; ok {
		for _, t := range Targets {
			for _, cand := range exact[t] {
				if c, ok := byNorm[norm(cand)]; ok && !claimed[c] {
					m[t] = c
					claimed[c] = true
					break
				}
			}
		}
	}
	for _, c := range columns {
		if claimed[c] {
			continue
		}
		t, ok := synonyms[norm(c)]
		if !ok || m[t] != "" {
			continue
		}
		m[t] = c
		claimed[c] = true
	}
	return m
}

// Validate checks a mapping from the commit body or the CLI against the
// file's columns. Unknown targets and unknown columns become a 422 invalid
// error with one entry per bad key.
func (m Mapping) Validate(columns []string) error {
	known := map[string]bool{}
	for _, t := range Targets {
		known[t] = true
	}
	have := map[string]bool{}
	for _, c := range columns {
		have[c] = true
	}
	fields := map[string]string{}
	for t, c := range m {
		if !known[t] {
			fields["mapping."+t] = "unknown target field"
			continue
		}
		if c != "" && !have[c] {
			fields["mapping."+t] = fmt.Sprintf("column %q is not in the file", c)
		}
	}
	if len(fields) > 0 {
		return model.Invalid(fields)
	}
	return nil
}

// ParseMappingFlag parses the CLI form "label=Title,sites=URL" into a
// Mapping. Keys are targets, values are column names as printed in the
// header; a value may be quoted with double quotes when it contains a
// comma.
func ParseMappingFlag(s string) (Mapping, error) {
	m := Mapping{}
	s = strings.TrimSpace(s)
	if s == "" {
		return m, nil
	}
	parts := splitFlag(s)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return nil, fmt.Errorf("importer: --map: %q is not target=column", p)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		found := false
		for _, t := range Targets {
			if t == k {
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("importer: --map: unknown target %q (one of %s)", k, strings.Join(Targets, ", "))
		}
		m[k] = strings.TrimSpace(v)
	}
	return m, nil
}

// splitFlag splits on commas outside double quotes and removes the quotes
// around a value, so notes="Comment, long" survives.
func splitFlag(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
		case r == ',' && !inQuote:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, cur.String())
	return parts
}

// Record is one identity ready to create. Email is the address the source
// held for this login; veil cannot adopt a foreign address as an alias, so
// Patch writes it into the notes where it stays readable.
type Record struct {
	Row      int // 1-based data row number, for error messages
	Label    string
	Sites    []string
	Username string
	Email    string
	Password string
	Notes    string
	TOTP     string
	Favorite bool
	// Extras holds the unmapped columns of the row in header order, dates
	// normalized to YYYY-MM-DD. Apply already appended them to Notes when
	// the mode was ExtraToNotes; they are kept here for callers that want
	// to turn them into custom fields instead.
	Extras []KV
}

// KV is a column name and its cell value.
type KV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// RowError explains why a data row was skipped.
type RowError struct {
	Row    int    `json:"row"`
	Reason string `json:"reason"`
}

// String renders "row 7: reason".
func (e RowError) String() string { return fmt.Sprintf("row %d: %s", e.Row, e.Reason) }

// Result is the JSON body of POST /v1/import/commit.
type Result struct {
	Created int      `json:"created"`
	Skipped int      `json:"skipped"`
	Errors  []string `json:"errors"`
}

// NewResult returns a Result whose Errors is an empty array, never null.
func NewResult() Result { return Result{Errors: []string{}} }

// AddError appends a row error to the result and counts it as skipped.
func (r *Result) AddError(row int, reason string) {
	r.Skipped++
	r.Errors = append(r.Errors, RowError{Row: row, Reason: reason}.String())
}

// Apply turns parsed rows into records using the confirmed mapping. Rows
// that hold nothing importable (no label, site, username, email, password
// or TOTP) are skipped with a reason, as are Bitwarden items that are not
// logins. Column names in the mapping must exist in p.Columns (see
// Mapping.Validate); unknown names are treated as unmapped.
func Apply(p *Parsed, m Mapping, extra ExtraMode) ([]Record, []RowError) {
	index := map[string]int{}
	for i, c := range p.Columns {
		index[c] = i
	}
	col := func(row []string, target string) string {
		name := m[target]
		if name == "" {
			return ""
		}
		i, ok := index[name]
		if !ok || i >= len(row) {
			return ""
		}
		return row[i]
	}
	mapped := map[string]bool{}
	for _, c := range m {
		if c != "" {
			mapped[c] = true
		}
	}
	ignore := ignoredColumns[p.Format]
	typeIdx, hasType := -1, false
	if p.Format == FormatBitwarden {
		typeIdx, hasType = index["type"]
	}

	var recs []Record
	var errs []RowError
	for n, row := range p.Rows {
		rowNo := n + 1
		if hasType && typeIdx < len(row) {
			if t := strings.ToLower(row[typeIdx]); t != "" && t != "login" {
				errs = append(errs, RowError{Row: rowNo, Reason: "Bitwarden item type " + t + " is not a login"})
				continue
			}
		}
		rec := Record{
			Row:      rowNo,
			Label:    col(row, TargetLabel),
			Sites:    SplitSites(col(row, TargetSites)),
			Username: col(row, TargetUsername),
			Email:    strings.ToLower(col(row, TargetEmail)),
			Password: col(row, TargetPassword),
			Notes:    col(row, TargetNotes),
			TOTP:     NormalizeTOTP(col(row, TargetTOTP), col(row, TargetLabel)),
			Favorite: ParseBool(col(row, TargetFavorite)),
		}
		for i, c := range p.Columns {
			if mapped[c] || ignore[strings.ToLower(c)] || i >= len(row) || row[i] == "" {
				continue
			}
			v := row[i]
			if d, ok := NormalizeDate(v, DateColumn(c)); ok {
				v = d
			}
			rec.Extras = append(rec.Extras, KV{Key: c, Value: v})
		}
		if rec.Label == "" {
			rec.Label = fallbackLabel(rec)
		}
		if rec.Label == "" && rec.Password == "" && rec.TOTP == "" {
			errs = append(errs, RowError{Row: rowNo, Reason: "nothing to import (no label, site, username, email, password or TOTP)"})
			continue
		}
		if extra == ExtraToNotes && len(rec.Extras) > 0 {
			rec.Notes = AppendExtras(rec.Notes, rec.Extras)
		}
		recs = append(recs, rec)
	}
	return recs, errs
}

// fallbackLabel names an identity that has no label column: the first
// site, else the email, else the username.
func fallbackLabel(r Record) string {
	if len(r.Sites) > 0 {
		return r.Sites[0]
	}
	if r.Email != "" {
		return r.Email
	}
	return r.Username
}

// AppendExtras adds "Key: value" lines after the notes, separated from
// existing text by a blank line. Multi-line values are indented.
func AppendExtras(notes string, extras []KV) string {
	var b strings.Builder
	b.WriteString(strings.TrimRight(notes, "\r\n \t"))
	if b.Len() > 0 {
		b.WriteString("\n\n")
	}
	for i, kv := range extras {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(kv.Key)
		b.WriteString(": ")
		v := strings.ReplaceAll(kv.Value, "\r\n", "\n")
		if strings.Contains(v, "\n") {
			b.WriteString("\n  ")
			b.WriteString(strings.ReplaceAll(v, "\n", "\n  "))
		} else {
			b.WriteString(v)
		}
	}
	return b.String()
}

// SplitSites breaks a cell into hostnames. Separators are newlines, commas,
// semicolons, pipes and whitespace. Each entry is reduced to its lowercase
// host (scheme, userinfo, port, path and query removed); Bitwarden style
// android app ids are kept as given. Duplicates are dropped.
func SplitSites(cell string) []string {
	if strings.TrimSpace(cell) == "" {
		return nil
	}
	parts := strings.FieldsFunc(cell, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '|' || unicode.IsSpace(r)
	})
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		h := Hostname(p)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

// Hostname extracts the lowercase host from a URL or bare host. It returns
// "" when nothing host-like remains.
func Hostname(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "androidapp://") || strings.HasPrefix(s, "android://") {
		return strings.ToLower(s)
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		// Fall back to cutting at the first path or query character.
		raw := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://"), "//")
		if i := strings.IndexAny(raw, "/?#"); i >= 0 {
			raw = raw[:i]
		}
		if i := strings.LastIndex(raw, "@"); i >= 0 {
			raw = raw[i+1:]
		}
		raw = strings.ToLower(strings.TrimSuffix(raw, "."))
		if raw == "" || strings.ContainsAny(raw, " \t\"'<>") {
			return ""
		}
		return raw
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return h
}

// ParseBool reads the favorite flag spellings exports use.
func ParseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "y", "x", "on", "favorite", "favourite", "starred":
		return true
	}
	return false
}

// NormalizeTOTP returns an otpauth URI for a TOTP cell: a URI is kept as
// is (trimmed); a bare base32 secret (spaces allowed) becomes
// otpauth://totp/<label>?secret=<SECRET> with the label as issuer. Anything
// else is returned trimmed for the identity service to validate.
func NormalizeTOTP(cell, label string) string {
	s := strings.TrimSpace(cell)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		return s
	}
	secret := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "-", ""))
	secret = strings.TrimRight(secret, "=")
	if secret == "" || !isBase32(secret) {
		return s
	}
	name := strings.TrimSpace(label)
	if name == "" {
		name = "veil"
	}
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", name)
	return "otpauth://totp/" + url.PathEscape(name) + "?" + q.Encode()
}

func isBase32(s string) bool {
	for _, r := range s {
		if !((r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7')) {
			return false
		}
	}
	return true
}

// Create builds the POST /v1/identities body for the record. Want is empty
// because imported values are supplied, not generated; the handler patches
// them in with Patch right after creation.
func (r Record) Create() model.IdentityCreate {
	return model.IdentityCreate{
		Label: r.Label,
		Sites: append([]string(nil), r.Sites...),
		Want:  []string{},
	}
}

// Patch builds the PATCH body that fills the imported values. The source
// email, when present, is written as the first line of the notes
// ("Email: x") because an address on a foreign domain cannot become an
// alias.
func (r Record) Patch() model.IdentityPatch {
	notes := r.Notes
	if r.Email != "" {
		line := "Email: " + r.Email
		if notes == "" {
			notes = line
		} else {
			notes = line + "\n\n" + notes
		}
	}
	p := model.IdentityPatch{Favorite: ptr(r.Favorite)}
	if r.Username != "" {
		p.Username = ptr(r.Username)
	}
	if r.Password != "" {
		p.Password = ptr(r.Password)
	}
	if notes != "" {
		p.Notes = ptr(notes)
	}
	return p
}

// TOTPSet returns the PUT /v1/identities/{id}/totp body, or nil when the
// record has no TOTP.
func (r Record) TOTPSet() *model.TOTPSet {
	if r.TOTP == "" {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(r.TOTP), "otpauth://") {
		return &model.TOTPSet{OTPAuthURI: r.TOTP}
	}
	return &model.TOTPSet{Secret: r.TOTP}
}

func ptr[T any](v T) *T { return &v }

// Columns returns the targets of a mapping that are set, sorted, for logs
// and the CLI dry run.
func (m Mapping) Columns() []string {
	var out []string
	for t, c := range m {
		if c != "" {
			out = append(out, t+"="+c)
		}
	}
	sort.Strings(out)
	return out
}
