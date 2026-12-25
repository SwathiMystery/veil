package importer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/model"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "csv", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSniffFixtures(t *testing.T) {
	cases := []struct {
		file    string
		format  Format
		columns int
		rows    int
		mapping Mapping
	}{
		{"bitwarden.csv", FormatBitwarden, 11, 5, Mapping{
			TargetLabel: "name", TargetSites: "login_uri", TargetUsername: "login_username",
			TargetPassword: "login_password", TargetNotes: "notes", TargetTOTP: "login_totp", TargetFavorite: "favorite",
		}},
		{"generic.csv", FormatGeneric, 7, 4, Mapping{
			TargetLabel: "Title", TargetSites: "URL", TargetUsername: "User", TargetPassword: "Pass",
			TargetNotes: "Comment", TargetTOTP: "2FA",
		}},
		{"chrome.csv", FormatGeneric, 5, 2, Mapping{
			TargetLabel: "name", TargetSites: "url", TargetUsername: "username", TargetPassword: "password", TargetNotes: "note",
		}},
		{"semicolon.csv", FormatGeneric, 5, 1, Mapping{
			TargetLabel: "name", TargetSites: "url", TargetUsername: "username", TargetPassword: "password",
		}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			s, err := Sniff(fixture(t, c.file), "")
			if err != nil {
				t.Fatal(err)
			}
			if s.Format != c.format {
				t.Errorf("format %q, want %q", s.Format, c.format)
			}
			if len(s.Columns) != c.columns {
				t.Errorf("columns %v, want %d", s.Columns, c.columns)
			}
			if len(s.Rows) != c.rows {
				t.Errorf("rows %d, want %d", len(s.Rows), c.rows)
			}
			if !reflect.DeepEqual(s.SuggestedMapping, c.mapping) {
				t.Errorf("mapping %v, want %v", s.SuggestedMapping, c.mapping)
			}
			p := s.Preview("up1")
			if p.UploadID != "up1" || p.DetectedFormat != c.format || p.Rows != c.rows {
				t.Errorf("preview header wrong: %+v", p)
			}
			if want := min(c.rows, PreviewRows); len(p.Preview) != want {
				t.Errorf("preview rows %d, want %d", len(p.Preview), want)
			}
			for _, tg := range Targets {
				if _, ok := p.SuggestedMapping[tg]; !ok {
					t.Errorf("suggested_mapping misses key %q", tg)
				}
			}
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{`"upload_id"`, `"detected_format"`, `"columns"`, `"preview"`, `"suggested_mapping"`} {
				if !strings.Contains(string(b), key) {
					t.Errorf("json misses %s: %s", key, b)
				}
			}
		})
	}
}

func TestApplyBitwarden(t *testing.T) {
	s, err := Sniff(fixture(t, "bitwarden.csv"), "")
	if err != nil {
		t.Fatal(err)
	}
	recs, errs := Apply(&s.Parsed, s.SuggestedMapping, ExtraToNotes)
	if len(recs) != 3 {
		t.Fatalf("records %d, want 3: %+v", len(recs), recs)
	}
	if len(errs) != 2 {
		t.Fatalf("errors %v, want 2 (note and card)", errs)
	}
	if !strings.Contains(errs[0].String(), "row 3") || !strings.Contains(errs[0].Reason, "note") {
		t.Errorf("first error %q", errs[0])
	}
	shop := recs[0]
	if shop.Label != "Example Shop" || shop.Username != "ann@example.com" || shop.Password != "Tr0ub4dor&3" || !shop.Favorite {
		t.Errorf("shop record %+v", shop)
	}
	if !reflect.DeepEqual(shop.Sites, []string{"shop.example.com"}) {
		t.Errorf("shop sites %v", shop.Sites)
	}
	if !strings.HasPrefix(shop.TOTP, "otpauth://totp/Example%20Shop") {
		t.Errorf("shop totp %q", shop.TOTP)
	}
	if !strings.HasPrefix(shop.Notes, "Order history lives here.\nSecond line.") {
		t.Errorf("notes lost original text: %q", shop.Notes)
	}
	if !strings.Contains(shop.Notes, "folder: Shopping") || !strings.Contains(shop.Notes, "fields: member_id: 4421") {
		t.Errorf("extras missing from notes: %q", shop.Notes)
	}
	if strings.Contains(shop.Notes, "reprompt") || strings.Contains(shop.Notes, "type:") {
		t.Errorf("bookkeeping columns leaked into notes: %q", shop.Notes)
	}
	bank := recs[2]
	if !reflect.DeepEqual(bank.Sites, []string{"bank.example.net"}) {
		t.Errorf("bank sites %v", bank.Sites)
	}
	if bank.TOTP != "otpauth://totp/Bank?issuer=Bank&secret=JBSWY3DPEHPK3PXP" {
		t.Errorf("bank totp from spaced secret %q", bank.TOTP)
	}
	if ts := bank.TOTPSet(); ts == nil || ts.OTPAuthURI == "" {
		t.Errorf("TOTPSet %+v", ts)
	}
	forum := recs[1]
	if forum.Favorite || forum.TOTP != "" || forum.TOTPSet() != nil {
		t.Errorf("forum record %+v", forum)
	}
	if forum.Notes != "" {
		t.Errorf("forum has no extras, notes %q", forum.Notes)
	}
}

func TestApplyGenericSkipsAndFallbacks(t *testing.T) {
	s, err := Sniff(fixture(t, "generic.csv"), "")
	if err != nil {
		t.Fatal(err)
	}
	recs, errs := Apply(&s.Parsed, s.SuggestedMapping, ExtraToNotes)
	if len(recs) != 3 {
		t.Fatalf("records %d: %+v", len(recs), recs)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Reason, "nothing to import") {
		t.Fatalf("errors %v", errs)
	}
	if !strings.Contains(recs[0].Notes, "Signup date: 2024-01-02") {
		t.Errorf("short month date not normalized: %q", recs[0].Notes)
	}
	if !strings.Contains(recs[1].Notes, "Signup date: 2023-08-15") {
		t.Errorf("day first date not normalized: %q", recs[1].Notes)
	}
	if recs[1].TOTP != "otpauth://totp/Books?issuer=Books&secret=GEZDGNBVGY3TQOJQ" {
		t.Errorf("books totp %q", recs[1].TOTP)
	}
	if recs[2].Label != "Only notes" || recs[2].Password != "" {
		t.Errorf("title-only row %+v", recs[2])
	}

	// Ignore mode leaves notes alone and keeps the extras on the record.
	recs2, _ := Apply(&s.Parsed, s.SuggestedMapping, ExtraIgnore)
	if strings.Contains(recs2[0].Notes, "Signup date") || len(recs2[0].Extras) != 1 {
		t.Errorf("ignore mode %+v", recs2[0])
	}

	// Without a label column the label falls back to the first site.
	m := Mapping{TargetSites: "URL", TargetPassword: "Pass"}
	recs3, _ := Apply(&s.Parsed, m, ExtraIgnore)
	if recs3[0].Label != "paper.example.com" {
		t.Errorf("fallback label %q", recs3[0].Label)
	}
	// Mapping that names a missing column is treated as unmapped.
	recs4, _ := Apply(&s.Parsed, Mapping{TargetLabel: "Nope", TargetUsername: "User"}, ExtraIgnore)
	if recs4[0].Label != "ann" {
		t.Errorf("label with bad column %q", recs4[0].Label)
	}
}

func TestSemicolonAndBOM(t *testing.T) {
	s, err := Sniff(fixture(t, "semicolon.csv"), "")
	if err != nil {
		t.Fatal(err)
	}
	if s.Columns[0] != "name" {
		t.Errorf("BOM not stripped: %q", s.Columns[0])
	}
	recs, _ := Apply(&s.Parsed, s.SuggestedMapping, ExtraToNotes)
	if len(recs) != 1 || recs[0].Password != "semi-pw" {
		t.Fatalf("recs %+v", recs)
	}
	if !strings.Contains(recs[0].Notes, "Created: 2024-03-05") {
		t.Errorf("unix timestamp in date column not normalized: %q", recs[0].Notes)
	}
}

func TestSniffHintAndErrors(t *testing.T) {
	s, err := Sniff(fixture(t, "chrome.csv"), FormatChrome)
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != FormatChrome || s.SuggestedMapping[TargetLabel] != "name" {
		t.Errorf("hint not honoured: %+v", s.Format)
	}
	for _, c := range []struct {
		data []byte
		err  error
	}{
		{nil, ErrEmpty},
		{[]byte("   \n\n"), ErrEmpty},
		{[]byte(",,,\na,b,c\n"), ErrNoHeader},
		{[]byte{0xff, 0xfe, 0x00, 0x41}, ErrNotCSV},
		{make([]byte, MaxBytes+1), ErrTooLarge},
	} {
		if _, err := Parse(c.data); err != c.err {
			t.Errorf("Parse(%q...) err %v, want %v", trunc(c.data), err, c.err)
		}
	}
	if _, err := ParseFormat("bogus"); err == nil {
		t.Error("ParseFormat accepted bogus")
	}
	if f, err := ParseFormat("auto"); err != nil || f != "" {
		t.Errorf("ParseFormat(auto) = %q, %v", f, err)
	}
	if f, _ := ParseFormat("Bitwarden"); f != FormatBitwarden {
		t.Errorf("ParseFormat case %q", f)
	}
	if Supported(FormatOnePassword) || !Supported(FormatBitwarden) {
		t.Error("Supported wrong")
	}
}

func trunc(b []byte) []byte {
	if len(b) > 12 {
		return b[:12]
	}
	return b
}

func TestDuplicateAndBlankHeaders(t *testing.T) {
	p, err := Parse([]byte("url,url,,url_2\na,b,c,d\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"url", "url_2", "column_3", "url_2_2"}
	if !reflect.DeepEqual(p.Columns, want) {
		t.Errorf("columns %v, want %v", p.Columns, want)
	}
	// Ragged rows pad and cut.
	p, err = Parse([]byte("a,b,c\n1\n1,2,3,4,5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Rows, [][]string{{"1", "", ""}, {"1", "2", "3"}}) {
		t.Errorf("rows %v", p.Rows)
	}
}

func TestMappingValidateAndFlag(t *testing.T) {
	cols := []string{"Title", "URL"}
	if err := (Mapping{TargetLabel: "Title", TargetSites: ""}).Validate(cols); err != nil {
		t.Errorf("valid mapping rejected: %v", err)
	}
	err := (Mapping{TargetLabel: "Nope", "phone": "URL"}).Validate(cols)
	var me *model.Error
	if !errorsAs(err, &me) || me.Status != 422 || len(me.Fields) != 2 {
		t.Fatalf("Validate err %v", err)
	}
	if _, ok := me.Fields["mapping.label"]; !ok {
		t.Errorf("fields %v", me.Fields)
	}
	if _, ok := me.Fields["mapping.phone"]; !ok {
		t.Errorf("fields %v", me.Fields)
	}

	m, err := ParseMappingFlag(`label=Title, sites=URL,notes="Comment, long"`)
	if err != nil {
		t.Fatal(err)
	}
	if m[TargetLabel] != "Title" || m[TargetSites] != "URL" || m[TargetNotes] != "Comment, long" {
		t.Errorf("flag mapping %v", m)
	}
	if _, err := ParseMappingFlag("phone=X"); err == nil {
		t.Error("unknown target accepted")
	}
	if _, err := ParseMappingFlag("label"); err == nil {
		t.Error("missing = accepted")
	}
	if got := m.Columns(); !reflect.DeepEqual(got, []string{"label=Title", "notes=Comment, long", "sites=URL"}) {
		t.Errorf("Columns %v", got)
	}
}

func errorsAs(err error, target **model.Error) bool {
	e, ok := err.(*model.Error)
	if ok {
		*target = e
	}
	return ok
}

func TestNormalizeDate(t *testing.T) {
	cases := []struct {
		in   string
		unix bool
		want string
		ok   bool
	}{
		{"2024-03-05", false, "2024-03-05", true},
		{"2024-03-05T14:22:10Z", false, "2024-03-05", true},
		{"2024-03-05 14:22:10", false, "2024-03-05", true},
		{"2024/3/5", false, "2024-03-05", true},
		{"03/15/2024", false, "2024-03-15", true},
		{"15/03/2024", false, "2024-03-15", true},
		{"05/03/2024", false, "2024-05-03", true}, // ambiguous: US order
		{"15.03.2024", false, "2024-03-15", true},
		{"3/5/24", false, "2024-03-05", true},
		{"January 2, 2006", false, "2006-01-02", true},
		{"2 Jan 2024", false, "2024-01-02", true},
		{"Mon, 02 Jan 2006 15:04:05 -0700", false, "2006-01-02", true},
		{"20240305", false, "2024-03-05", true},
		{"1709647330", true, "2024-03-05", true},
		{"1709647330000", true, "2024-03-05", true},
		{"1709647330", false, "", false},
		{"31/02/2024", false, "", false},
		{"13/13/2024", false, "", false},
		{"1800-01-01", false, "", false},
		{"hello", false, "", false},
		{"", false, "", false},
		{"12345", false, "", false},
		{"Tr0ub4dor&3", false, "", false},
		{"+1 555 010 2234", true, "", false},
	}
	for _, c := range cases {
		got, ok := NormalizeDate(c.in, c.unix)
		if got != c.want || ok != c.ok {
			t.Errorf("NormalizeDate(%q, %v) = %q, %v; want %q, %v", c.in, c.unix, got, ok, c.want, c.ok)
		}
	}
	for name, want := range map[string]bool{"created_at": true, "Signup date": true, "revisionDate": true, "Last Used": true, "password": false, "notes": false, "format": false} {
		if DateColumn(name) != want {
			t.Errorf("DateColumn(%q) = %v", name, !want)
		}
	}
}

func TestSplitSitesAndHostname(t *testing.T) {
	got := SplitSites("https://a.example.com/login?x=1\nhttp://user:pw@B.Example.com:8443/,c.example.com;d.example.com | https://a.example.com/other androidapp://com.example.app")
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "androidapp://com.example.app"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SplitSites = %v, want %v", got, want)
	}
	if SplitSites("  ") != nil {
		t.Error("blank cell should give nil")
	}
	if h := Hostname("Example.COM."); h != "example.com" {
		t.Errorf("Hostname trailing dot %q", h)
	}
	if h := Hostname("not a host"); h != "" {
		t.Errorf("Hostname(junk) = %q", h)
	}
}

func TestNormalizeTOTPAndBool(t *testing.T) {
	if got := NormalizeTOTP(" otpauth://totp/x?secret=ABC ", "L"); got != "otpauth://totp/x?secret=ABC" {
		t.Errorf("uri %q", got)
	}
	if got := NormalizeTOTP("jbsw y3dp-ehpk 3pxp====", ""); got != "otpauth://totp/veil?issuer=veil&secret=JBSWY3DPEHPK3PXP" {
		t.Errorf("secret %q", got)
	}
	if got := NormalizeTOTP("not base32!", "L"); got != "not base32!" {
		t.Errorf("junk should pass through: %q", got)
	}
	if ts := (Record{TOTP: "not base32!"}).TOTPSet(); ts == nil || ts.Secret != "not base32!" {
		t.Errorf("TOTPSet secret %+v", ts)
	}
	for in, want := range map[string]bool{"1": true, "TRUE": true, "yes": true, "x": true, "0": false, "": false, "no": false} {
		if ParseBool(in) != want {
			t.Errorf("ParseBool(%q) != %v", in, want)
		}
	}
}

func TestResultJSON(t *testing.T) {
	r := NewResult()
	b, _ := json.Marshal(r)
	if string(b) != `{"created":0,"skipped":0,"errors":[]}` {
		t.Errorf("empty result json %s", b)
	}
	r.Created = 2
	r.AddError(4, "boom")
	b, _ = json.Marshal(r)
	if string(b) != `{"created":2,"skipped":1,"errors":["row 4: boom"]}` {
		t.Errorf("result json %s", b)
	}
}

func TestAppendExtras(t *testing.T) {
	got := AppendExtras("Base\n", []KV{{"a", "1"}, {"multi", "x\r\ny"}})
	want := "Base\n\na: 1\nmulti: \n  x\n  y"
	if got != want {
		t.Errorf("AppendExtras = %q, want %q", got, want)
	}
	if got := AppendExtras("", []KV{{"k", "v"}}); got != "k: v" {
		t.Errorf("AppendExtras empty notes = %q", got)
	}
}

func FuzzSniff(f *testing.F) {
	for _, name := range []string{"bitwarden.csv", "generic.csv", "chrome.csv", "semicolon.csv"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "csv", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte("a,b\n\"unterminated,2\n"))
	f.Add([]byte(";;;\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Sniff(data, "")
		if err != nil {
			return
		}
		if len(s.Columns) == 0 {
			t.Fatal("parsed with no columns")
		}
		for _, r := range s.Rows {
			if len(r) != len(s.Columns) {
				t.Fatalf("row width %d != %d", len(r), len(s.Columns))
			}
		}
		recs, _ := Apply(&s.Parsed, s.SuggestedMapping, ExtraToNotes)
		for _, r := range recs {
			if r.Label == "" && r.Password == "" && r.TOTP == "" {
				t.Fatal("empty record emitted")
			}
			r.Patch()
			r.Create()
			r.TOTPSet()
		}
		s.Preview("x")
	})
}
