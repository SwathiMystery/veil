package httpapi

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/crypto"
)

const importCSV = "name,url,username,password,totp,notes\n" +
	"Acme,https://acme.example/login,bob,secret1,JBSWY3DPEHPK3PXP,first\n" +
	"=cmd(),shop.example,alice,secret2,,\n" +
	"Broken,broken.example,carol,secret3,not base32 at all!!,\n"

// TestImportCommit stages a CSV, checks the staged bytes are encrypted,
// commits with a mapping and reads the created identities back.
func TestImportCommit(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()

	body, ct := multipartCSV(t, importCSV, "generic")
	rr := e.do("POST", "/v1/import", body, asSession, map[string]string{"Content-Type": ct})
	if rr.Code != 200 {
		t.Fatalf("import: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "import_preview.json", rr.Body.Bytes())
	preview := decodeBody(t, rr)
	uploadID := preview["upload_id"].(string)
	if n := len(preview["preview"].([]any)); n != 3 {
		t.Fatalf("preview rows %d", n)
	}
	if preview["suggested_mapping"].(map[string]any)["label"] != "name" {
		t.Fatalf("suggested mapping %v", preview["suggested_mapping"])
	}

	// The staged copy is a V class blob without the plaintext.
	var blob []byte
	if err := e.st.DB.QueryRowContext(ctx, `SELECT data_enc FROM import_upload WHERE id = ?`, uploadID).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if c, err := crypto.ClassOf(blob); err != nil || c != crypto.ClassV {
		t.Fatalf("staged class %v %v", c, err)
	}
	if strings.Contains(string(blob), "secret1") {
		t.Fatal("staged upload holds plaintext")
	}

	rr = e.do("POST", "/v1/import/commit", map[string]any{"upload_id": uploadID, "mapping": map[string]string{"label": "nope"}}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("bad mapping: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/import/commit", map[string]any{"upload_id": uploadID, "extra_columns": "drop"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("bad extra mode: %d", rr.Code)
	}
	rr = e.do("POST", "/v1/import/commit", map[string]any{"upload_id": "zzzzzzzzzzzzzzzzzzzzzzzzzz"}, asSession, nil)
	if rr.Code != 404 {
		t.Fatalf("unknown upload: %d %s", rr.Code, rr.Body.String())
	}

	rr = e.do("POST", "/v1/import/commit", map[string]any{
		"upload_id": uploadID,
		"mapping":   map[string]string{"label": "name", "sites": "url", "username": "username", "password": "password", "totp": "totp", "notes": "notes"},
	}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("commit: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "import_result.json", rr.Body.Bytes())
	res := decodeBody(t, rr)
	if res["created"].(float64) != 2 || res["skipped"].(float64) != 1 {
		t.Fatalf("result %v", res)
	}
	if errs := res["errors"].([]any); len(errs) != 1 || !strings.HasPrefix(errs[0].(string), "row 3:") {
		t.Fatalf("errors %v", errs)
	}
	// The upload is gone after commit.
	rr = e.do("POST", "/v1/import/commit", map[string]any{"upload_id": uploadID}, asSession, nil)
	if rr.Code != 404 {
		t.Fatalf("commit twice: %d", rr.Code)
	}

	// The rows that failed left nothing behind; the good ones carry their
	// values and TOTP.
	rr = e.do("GET", "/v1/identities?q=acme", nil, asSession, nil)
	items := decodeBody(t, rr)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("acme items %d", len(items))
	}
	acme := items[0].(map[string]any)
	if acme["has_totp"] != true || acme["username"] != "bob" {
		t.Fatalf("acme %v", acme)
	}
	rr = e.do("GET", "/v1/identities", nil, asSession, nil)
	if n := len(decodeBody(t, rr)["items"].([]any)); n != 2 {
		t.Fatalf("identities %d", n)
	}
}

// TestImportValidation covers the multipart edge cases.
func TestImportValidation(t *testing.T) {
	e := newEnv(t)
	rr := e.do("POST", "/v1/import", []byte("name,url\n"), asSession, map[string]string{"Content-Type": "text/csv"})
	if rr.Code != 400 {
		t.Fatalf("not multipart: %d %s", rr.Code, rr.Body.String())
	}
	body, ct := multipartCSV(t, importCSV, "nonsense")
	rr = e.do("POST", "/v1/import", body, asSession, map[string]string{"Content-Type": ct})
	if rr.Code != 422 {
		t.Fatalf("bad format hint: %d %s", rr.Code, rr.Body.String())
	}
	body, ct = multipartCSV(t, "   \n", "")
	rr = e.do("POST", "/v1/import", body, asSession, map[string]string{"Content-Type": ct})
	if rr.Code != 422 {
		t.Fatalf("empty file: %d %s", rr.Code, rr.Body.String())
	}
	if _, b := decodeErr(t, rr); b["fields"].(map[string]any)["file"] == nil {
		t.Fatalf("empty file fields %v", b)
	}
}

// TestExport checks the password gate, the JSON document and the CSV
// layout.
func TestExport(t *testing.T) {
	e := newEnv(t)
	createIdentity(t, e, map[string]any{"label": "=Acme", "host": "acme.example", "want": []string{"username", "password"}})
	createIdentity(t, e, map[string]any{"label": "Shop", "want": []string{"password"}})

	rr := e.do("POST", "/v1/export", map[string]any{"password": "wrong", "format": "json"}, asSession, nil)
	if rr.Code != 401 {
		t.Fatalf("export wrong password: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/export", map[string]any{"password": e.password, "format": "xml"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("export bad format: %d", rr.Code)
	}

	rr = e.do("POST", "/v1/export", map[string]any{"password": e.password, "format": "json", "include_messages": true}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("export json: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "export.json", rr.Body.Bytes())
	doc := decodeBody(t, rr)
	if n := len(doc["identities"].([]any)); n != 2 {
		t.Fatalf("exported %d identities", n)
	}
	if n := len(doc["messages"].([]any)); n != 1 {
		t.Fatalf("exported %d messages", n)
	}
	if !strings.HasPrefix(rr.Header().Get("Content-Disposition"), `attachment; filename="veil-export-`) {
		t.Fatalf("disposition %q", rr.Header().Get("Content-Disposition"))
	}

	rr = e.do("POST", "/v1/export", map[string]any{"password": e.password, "format": "csv"}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("export csv: %d %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("csv content type %q", ct)
	}
	if !strings.HasSuffix(rr.Header().Get("Content-Disposition"), `.csv"`) {
		t.Fatalf("csv disposition %q", rr.Header().Get("Content-Disposition"))
	}
	rows, err := csv.NewReader(strings.NewReader(rr.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || strings.Join(rows[0], ",") != strings.Join(exportCSVHeader, ",") {
		t.Fatalf("csv rows %v", rows)
	}
	found := false
	for _, row := range rows[1:] {
		if row[0] == "'=Acme" {
			found = true
			if row[1] != "acme.example" || row[2] == "" || row[4] == "" {
				t.Fatalf("acme row %v", row)
			}
		}
	}
	if !found {
		t.Fatalf("formula label not neutralised: %v", rows)
	}
	// Exports are audited without content.
	audited := false
	for _, it := range decodeBody2(t, e.do("GET", "/v1/audit", nil, asSession, nil)) {
		if it["event"] == eventExport {
			audited = true
		}
	}
	if !audited {
		t.Fatal("export not audited")
	}
}
