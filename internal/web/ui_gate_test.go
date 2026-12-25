package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/SwathiMystery/veil/ui"
)

// uiBudget is the uncompressed size limit of everything served under /app/
// plus index.html. ui/check.mjs enforces the same number for developers
// with node; this test is the gate that runs under go test and in CI. It
// was 150 KB until the 38 KB Bricolage Grotesque woff2 (ui/fonts) was
// bundled and the docs/DESIGN.md components (sidebar with inline icons,
// stat strip, pills, two-column detail) were added; those are why it is
// 224 KB now.
const uiBudget = 224 * 1024

// envelopeRoutes are list endpoints that answer {"items":[...],"next_cursor"}.
// Views must read them through V.apiAll (or unwrap .items by hand); calling
// V.api('GET', ...) on them and treating the result as an array is the bug
// behind the identities and compose screens crashing.
var envelopeRoutes = regexp.MustCompile(`V\.api\('GET', '/v1/(aliases|identities|messages)(\?[^']*)?'\)`)

func uiFiles(t *testing.T) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := fs.WalkDir(ui.Files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := fs.ReadFile(ui.Files, name)
		if err != nil {
			return err
		}
		files[name] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("ui.Files is empty")
	}
	return files
}

func TestUISizeBudget(t *testing.T) {
	total := 0
	for name, data := range uiFiles(t) {
		total += len(data)
		t.Logf("%7d %s", len(data), name)
	}
	t.Logf("%7d total (limit %d)", total, uiBudget)
	if total > uiBudget {
		t.Errorf("ui is %d bytes, limit is %d", total, uiBudget)
	}
}

func TestUIEmbeddedIsCached(t *testing.T) {
	h, err := New(Options{Assets: ui.Files, Build: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if !h.Cached() {
		t.Fatal("embed.FS assets are not served from the precomputed table")
	}
	files := uiFiles(t)
	for name := range files {
		if name == IndexFile {
			continue
		}
		if _, ok := h.cache[name]; !ok {
			t.Errorf("%s missing from the asset table", name)
		}
	}
	if len(h.cache) != len(files)-1 {
		t.Errorf("table has %d entries, want %d", len(h.cache), len(files)-1)
	}
}

func TestUIIndexCSP(t *testing.T) {
	html := string(uiFiles(t)[IndexFile])
	scriptRe := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	for _, m := range scriptRe.FindAllStringSubmatch(html, -1) {
		if !regexp.MustCompile(`\bsrc\s*=`).MatchString(m[1]) {
			t.Error("inline <script> without src in index.html")
		}
		if strings.TrimSpace(m[2]) != "" {
			t.Error("inline script body in index.html")
		}
	}
	for _, c := range []struct {
		re  string
		msg string
	}{
		{`(?i)<[^>]+\son[a-z]+\s*=`, "inline event handler attribute"},
		{`(?i)<[^>]+\sstyle\s*=`, "inline style attribute"},
		{`(?i)javascript:`, "javascript: URL"},
		{`(?i)<style\b`, "<style> block"},
	} {
		if regexp.MustCompile(c.re).MatchString(html) {
			t.Errorf("index.html: %s", c.msg)
		}
	}
	// Every /app/ reference must exist in the embedded tree.
	refRe := regexp.MustCompile(`(?:src|href)="/app/([^"?]+)(?:\?[^"]*)?"`)
	files := uiFiles(t)
	n := 0
	for _, m := range refRe.FindAllStringSubmatch(html, -1) {
		n++
		if _, ok := files[m[1]]; !ok {
			t.Errorf("index.html references missing asset %s", m[1])
		}
	}
	if n == 0 {
		t.Error("index.html references no assets under /app/")
	}
}

func TestUISourceHygiene(t *testing.T) {
	bad := []*regexp.Regexp{
		regexp.MustCompile(`\binnerHTML\b`),
		regexp.MustCompile(`insertAdjacentHTML`),
		regexp.MustCompile(`document\.write`),
		regexp.MustCompile(`\beval\(`),
		regexp.MustCompile(`setAttribute\(\s*['"]style['"]`),
		regexp.MustCompile(`new Function\(`),
	}
	for name, data := range uiFiles(t) {
		// Binary assets (the bundled woff2 font) are not source: decoding
		// them as text yields U+FFFD, which is not a typography slip.
		if !isTextAsset(name) {
			continue
		}
		text := string(data)
		for i, line := range strings.Split(text, "\n") {
			for _, r := range line {
				if forbiddenRune(r) {
					t.Errorf("%s:%d: forbidden character U+%04X", name, i+1, r)
					break
				}
			}
		}
		if !strings.HasSuffix(name, ".js") {
			continue
		}
		for _, re := range bad {
			if re.MatchString(text) {
				t.Errorf("%s uses %s", name, re.String())
			}
		}
		if m := envelopeRoutes.FindString(text); m != "" {
			t.Errorf("%s reads a list envelope as an array: %s (use V.apiAll)", name, m)
		}
	}
}

// isTextAsset reports whether an embedded file is source the hygiene rules
// apply to: markup, scripts, styles and SVG. Fonts and bitmaps are skipped.
func isTextAsset(name string) bool {
	switch {
	case strings.HasSuffix(name, ".html"), strings.HasSuffix(name, ".js"), strings.HasSuffix(name, ".css"), strings.HasSuffix(name, ".svg"):
		return true
	}
	return false
}

// forbiddenRune matches the SCOPE_R1 style rule: no en or em dash, no
// ellipsis character, no arrows, no emoji.
func forbiddenRune(r rune) bool {
	switch {
	case r == 0x2013 || r == 0x2014 || r == 0x2026:
		return true
	case r >= 0x2190 && r <= 0x21FF:
		return true
	case r >= 0x2600 && r <= 0x27BF:
		return true
	case r >= 0x1F000 && r <= 0x1FAFF:
		return true
	}
	return r > unicode.MaxASCII && unicode.Is(unicode.So, r)
}
